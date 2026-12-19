package fleet

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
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
	Name              string              `json:"name"`
	Network           string              `json:"network,omitempty"`
	Driver            string              `json:"driver,omitempty"`
	APIURL            string              `json:"apiURL"`
	UIURL             string              `json:"uiURL,omitempty"`
	AuthHeader        string              `json:"authHeader,omitempty"` // default "Authorization"
	TokenRef          *v1alpha1.SecretRef `json:"tokenRef,omitempty"`
	AllowInsecureHTTP bool                `json:"allowInsecureHTTP,omitempty"`
}

// TrustedEdgeConfig permits plaintext HTTP on a non-loopback Fleet listener ONLY from explicitly
// listed narrow proxy CIDRs when TLS is terminated at a trusted edge proxy.
type TrustedEdgeConfig struct {
	Enabled bool     `json:"enabled"`
	CIDRs   []string `json:"cidrs"`
}

func (e *TrustedEdgeConfig) active() bool {
	return e != nil && e.Enabled
}

// ListenerSecurity is the access policy of a Fleet listener. Non-loopback listeners require
// Sources, Auth, and either TLS or TrustedEdge.
type ListenerSecurity struct {
	Sources     *v1alpha1.SourcePolicy      `json:"sources,omitempty"`
	Auth        *v1alpha1.InboundAuthSpec   `json:"auth,omitempty"`
	TLS         *v1alpha1.ListenerTLSConfig `json:"tls,omitempty"`
	TrustedEdge *TrustedEdgeConfig          `json:"trustedEdge,omitempty"`
}

// Config configures the standalone `warden fleet` aggregator server or the controller-backed Fleet
// listener. Cells is ignored by the latter, where the controller provides snapshots.
type Config struct {
	Listen ListenConfig `json:"listen,omitempty"`
	ListenerSecurity
	Cells []CellEndpoint `json:"cells,omitempty"`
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
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// validate enforces listener, authentication, TLS/trustedEdge, and cell URL security invariants.
func (c *Config) validate() error {
	if c.Listen.Port < 1 || c.Listen.Port > 65535 {
		return fmt.Errorf("listen.port must be 1..65535, got %d", c.Listen.Port)
	}
	if err := c.ListenerSecurity.validate(c.ListenAddr()); err != nil {
		return err
	}
	seen := make(map[string]struct{}, len(c.Cells))
	for i, ep := range c.Cells {
		if strings.TrimSpace(ep.Name) == "" {
			return fmt.Errorf("cells[%d].name is required", i)
		}
		if _, dup := seen[ep.Name]; dup {
			return fmt.Errorf("duplicate cell name %q", ep.Name)
		}
		seen[ep.Name] = struct{}{}
		if err := ep.validateAPIURL(fmt.Sprintf("cells[%q].apiURL", ep.Name)); err != nil {
			return err
		}
		if strings.TrimSpace(ep.UIURL) != "" {
			if err := validateCellURL(
				fmt.Sprintf("cells[%q].uiURL", ep.Name),
				ep.UIURL,
				false,
			); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateAPIURL checks the polled URL, requiring https:// wherever a token would leave the host.
func (ep CellEndpoint) validateAPIURL(field string) error {
	return validateCellURL(field, ep.APIURL, ep.TokenRef != nil && !ep.AllowInsecureHTTP)
}

func validateCellURL(field, raw string, requireHTTPSOffHost bool) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fmt.Errorf("%s is required", field)
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("%s %q: %w", field, raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("%s %q must use http:// or https://", field, raw)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("%s %q must include a host", field, raw)
	}
	if u.User != nil {
		return fmt.Errorf("%s must not contain embedded userinfo credentials", field)
	}
	if requireHTTPSOffHost && scheme != "https" && !v1alpha1.IsLoopbackEndpoint(u.Host) {
		return fmt.Errorf(
			"%s %q must use https:// when tokenRef is configured for a non-loopback endpoint (or set allowInsecureHTTP: true explicitly)",
			field,
			raw,
		)
	}
	return nil
}

// validate ensures a non-loopback listener on addr enforces source CIDR filtering, inbound
// authentication, and either TLS or a narrowly scoped trustedEdge proxy configuration.
func (s ListenerSecurity) validate(addr string) error {
	if s.Sources != nil {
		for _, cidr := range s.Sources.CIDRs {
			if _, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err != nil {
				return fmt.Errorf("sources.cidrs: invalid CIDR %q: %w", cidr, err)
			}
		}
	}
	if s.TrustedEdge.active() {
		if len(s.TrustedEdge.CIDRs) == 0 {
			return errors.New("trustedEdge.cidrs must be non-empty when trustedEdge is enabled")
		}
		for _, cidr := range s.TrustedEdge.CIDRs {
			pfx, err := netip.ParsePrefix(strings.TrimSpace(cidr))
			if err != nil {
				return fmt.Errorf("trustedEdge.cidrs: invalid CIDR %q: %w", cidr, err)
			}
			if pfx.Bits() == 0 || !v1alpha1.NarrowProxyPrefix(cidr) {
				return fmt.Errorf(
					"trustedEdge.cidrs must not contain wildcard prefix or broad network %q",
					cidr,
				)
			}
		}
	}

	validateAuth := func() error {
		if s.Auth == nil || s.Auth.Mode == "" {
			return nil
		}
		return v1alpha1.ValidateListenerAuth(
			*s.Auth,
			s.TLS,
			s.TrustedEdge.active(),
			v1alpha1.IsPublicExposure(s.Sources, nil),
		)
	}
	if v1alpha1.IsLoopbackEndpoint(addr) {
		return validateAuth()
	}
	if s.Sources == nil || len(s.Sources.CIDRs) == 0 {
		return fmt.Errorf("non-loopback fleet listener %q requires sources.cidrs", addr)
	}
	if s.Auth == nil || s.Auth.Mode == "" || s.Auth.Mode == v1alpha1.InboundAuthNone {
		return fmt.Errorf(
			"non-loopback fleet listener %q requires inbound authentication (auth.mode cannot be empty or \"none\")",
			addr,
		)
	}
	if s.Auth.Mode == v1alpha1.InboundAuthOIDC && s.Auth.OIDC != nil &&
		!s.Auth.OIDC.HasAllowlist() && v1alpha1.IsPublicExposure(s.Sources, nil) {
		return fmt.Errorf(
			"public fleet listener %q with OIDC auth requires at least one of allowedEmails, allowedDomains, or allowedGroups",
			addr,
		)
	}
	if s.TLS != nil {
		return validateAuth()
	}
	if !s.TrustedEdge.active() {
		return fmt.Errorf(
			"non-loopback fleet listener %q requires tls or an explicit trustedEdge configuration",
			addr,
		)
	}
	if pw := s.Auth.Password; s.Auth.Mode == v1alpha1.InboundAuthPassword &&
		(pw == nil || !strings.HasPrefix(strings.ToLower(strings.TrimSpace(pw.PublicOrigin)), "https://")) {
		return fmt.Errorf(
			"non-loopback fleet listener %q with password auth behind trustedEdge requires password.publicOrigin with https://",
			addr,
		)
	}
	return validateAuth()
}
