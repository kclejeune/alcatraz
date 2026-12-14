package fleet

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
)

// RouteBrief summarizes a single route on a cell for fleet-level visibility.
type RouteBrief struct {
	Name       string   `json:"name"`
	Protocol   string   `json:"protocol"`
	Port       int      `json:"port"`
	Upstream   string   `json:"upstream"`
	Enabled    bool     `json:"enabled"`
	AuthMode   string   `json:"authMode,omitempty"`
	Hosts      []string `json:"hosts,omitempty"`
	Paths      []string `json:"paths,omitempty"`
	CrowdSec   bool     `json:"crowdsec,omitempty"`
	Reachable  *bool    `json:"reachable,omitempty"`
	ProbeError string   `json:"probeError,omitempty"`
}

// CellSummary aggregates status, network topology, and route summaries for one cell.
type CellSummary struct {
	Phase             string       `json:"phase,omitempty"`
	ConfigOnly        bool         `json:"configOnly,omitempty"`
	RoutesConfigured  int          `json:"routesConfigured,omitempty"`
	Name              string       `json:"name"`
	Namespace         string       `json:"namespace,omitempty"`
	Driver            string       `json:"driver"`
	Role              string       `json:"role"`
	OverlayNetwork    string       `json:"overlayNetwork,omitempty"`
	UIURL             string       `json:"uiUrl,omitempty"`
	Up                bool         `json:"up"`
	NodeName          string       `json:"nodeName,omitempty"`
	Peers             int          `json:"peers"`
	RoutesTotal       int          `json:"routesTotal"`
	RoutesActive      int          `json:"routesActive"`
	ReachableRoutes   int          `json:"reachableRoutes"`
	UnreachableRoutes int          `json:"unreachableRoutes"`
	TotalConns        int64        `json:"totalConns"`
	TotalErrors       int64        `json:"totalErrors"`
	SourceCIDRs       []string     `json:"sourceCidrs,omitempty"`
	Routes            []RouteBrief `json:"routes,omitempty"`
	LastChecked       time.Time    `json:"lastChecked"`
	Error             string       `json:"error,omitempty"`
}

// FleetTotals rolls up counts across all cells in the fleet.
type FleetTotals struct {
	Cells        int   `json:"cells"`
	CellsUp      int   `json:"cellsUp"`
	RoutesActive int   `json:"routesActive"`
	RoutesTotal  int   `json:"routesTotal"`
	Peers        int   `json:"peers"`
	TotalConns   int64 `json:"totalConns"`
	TotalErrors  int64 `json:"totalErrors"`
}

// Snapshot is the top-level JSON payload returned by GET /api/fleet.
type Snapshot struct {
	Partial     bool          `json:"partial,omitempty"`
	Mode        string        `json:"mode"`
	Cells       []CellSummary `json:"cells"`
	Totals      FleetTotals   `json:"totals"`
	GeneratedAt time.Time     `json:"generatedAt"`
}

// Source produces a read-only Fleet Snapshot from either Kubernetes Cell CRs or polled cell UIs.
type Source interface {
	Snapshot(ctx context.Context) (Snapshot, error)
}

// ComputeTotals computes FleetTotals from a slice of CellSummary.
func ComputeTotals(cells []CellSummary) FleetTotals {
	var t FleetTotals
	t.Cells = len(cells)
	for _, c := range cells {
		if c.Up {
			t.CellsUp++
		}
		t.RoutesActive += c.RoutesActive
		t.RoutesTotal += c.RoutesTotal
		t.Peers += c.Peers
		t.TotalConns += c.TotalConns
		t.TotalErrors += c.TotalErrors
	}
	return t
}

// CellEndpoint declares a cell Admin UI endpoint to poll in standalone fleet mode.
type CellEndpoint struct {
	Name       string              `json:"name"`
	Network    string              `json:"network,omitempty"`
	Driver     string              `json:"driver,omitempty"`
	APIURL     string              `json:"apiURL"`
	UIURL      string              `json:"uiURL,omitempty"`
	AuthHeader string              `json:"authHeader,omitempty"` // default "Authorization"
	TokenRef   *v1alpha1.SecretRef `json:"tokenRef,omitempty"`
}

// Config configures the standalone `warden fleet` aggregator server.
type Config struct {
	Listen  ListenConfig                `json:"listen,omitempty"`
	Sources *v1alpha1.SourcePolicy      `json:"sources,omitempty"`
	Auth    *v1alpha1.InboundAuthSpec   `json:"auth,omitempty"`
	TLS     *v1alpha1.ListenerTLSConfig `json:"tls,omitempty"`
	Cells   []CellEndpoint              `json:"cells"`
}

// ListenConfig controls the bind address and port of the fleet dashboard.
type ListenConfig struct {
	Address string `json:"address,omitempty"`
	Port    int    `json:"port,omitempty"`
}

// LoadConfig reads and validates a fleet YAML/JSON configuration file.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read fleet config %q: %w", path, err)
	}
	var cfg Config
	if err := yaml.UnmarshalStrict(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse fleet config %q: %w", path, err)
	}
	if cfg.Listen.Address == "" {
		cfg.Listen.Address = "127.0.0.1"
	}
	if cfg.Listen.Port == 0 {
		cfg.Listen.Port = 9090
	}
	if cfg.Listen.Port < 1 || cfg.Listen.Port > 65535 {
		return nil, fmt.Errorf("listen.port must be 1..65535, got %d", cfg.Listen.Port)
	}
	seen := make(map[string]struct{}, len(cfg.Cells))
	for i, c := range cfg.Cells {
		if strings.TrimSpace(c.Name) == "" {
			return nil, fmt.Errorf("cells[%d].name is required", i)
		}
		if _, dup := seen[c.Name]; dup {
			return nil, fmt.Errorf("duplicate cell name %q", c.Name)
		}
		seen[c.Name] = struct{}{}
		if strings.TrimSpace(c.APIURL) == "" {
			return nil, fmt.Errorf("cells[%q].apiURL is required", c.Name)
		}
	}
	return &cfg, nil
}
