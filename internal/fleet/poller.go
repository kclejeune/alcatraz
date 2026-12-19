package fleet

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kclejeune/alcatraz/internal/secrets"
)

const (
	defaultCellPollTimeout = 2 * time.Second
	defaultCacheTTL        = 3 * time.Second
	maxCellResponseBytes   = 1 << 20 // 1 MiB
)

// PollingSource aggregates live status and routes from configured cell Admin UI endpoints.
type PollingSource struct {
	cells    []CellEndpoint
	resolver secrets.Resolver
	httpCli  *http.Client
	cacheTTL time.Duration

	mu       sync.Mutex
	pending  chan struct{}
	cached   Snapshot
	cachedAt time.Time
}

// NewPollingSource constructs a PollingSource for standalone multi-cell fleet aggregation.
// Redirects are always disabled so configured bearer tokens can never be forwarded to a redirect
// target.
func NewPollingSource(
	cells []CellEndpoint,
	resolver secrets.Resolver,
	httpCli *http.Client,
) *PollingSource {
	client := http.Client{Timeout: defaultCellPollTimeout}
	if httpCli != nil {
		client = *httpCli
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &PollingSource{
		cells:    append([]CellEndpoint(nil), cells...),
		resolver: resolver,
		httpCli:  &client,
		cacheTTL: defaultCacheTTL,
	}
}

// Snapshot concurrently polls each configured cell's read-only /api/status and /api/routes.
func (p *PollingSource) Snapshot(ctx context.Context) (Snapshot, error) {
	p.mu.Lock()
	if !p.cachedAt.IsZero() && time.Since(p.cachedAt) < p.cacheTTL {
		snap := p.cached
		p.mu.Unlock()
		return snap, nil
	}
	if done := p.pending; done != nil {
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return Snapshot{}, ctx.Err()
		case <-done:
			return p.Snapshot(ctx)
		}
	}
	p.pending = make(chan struct{})
	p.mu.Unlock()
	defer func() { p.mu.Lock(); close(p.pending); p.pending = nil; p.mu.Unlock() }()
	results := make([]CellSummary, len(p.cells))
	var wg sync.WaitGroup
	for i, ep := range p.cells {
		wg.Add(1)
		go func(idx int, cellEP CellEndpoint) {
			defer wg.Done()
			results[idx] = p.pollCell(ctx, cellEP)
		}(i, ep)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		return results[i].Name < results[j].Name
	})
	now := time.Now().UTC()
	snap := Snapshot{
		Mode:        "fleet",
		Cells:       results,
		Totals:      ComputeTotals(results),
		GeneratedAt: now,
	}
	p.mu.Lock()
	if ctx.Err() == nil {
		p.cached = snap
		p.cachedAt = time.Now()
	}
	p.mu.Unlock()
	return snap, ctx.Err()
}

func (p *PollingSource) pollCell(ctx context.Context, ep CellEndpoint) CellSummary {
	now := time.Now().UTC()
	uiURL := strings.TrimSpace(ep.UIURL)
	if uiURL == "" {
		uiURL = strings.TrimRight(strings.TrimSpace(ep.APIURL), "/")
	}
	summary := CellSummary{
		Name:           ep.Name,
		Driver:         ep.Driver,
		OverlayNetwork: ep.Network,
		UIURL:          uiURL,
		LastChecked:    now,
	}

	if err := ep.validateAPIURL("apiURL"); err != nil {
		summary.Error = err.Error()
		return summary
	}

	var authHeader, authVal string
	if ep.TokenRef != nil && p.resolver != nil {
		raw, err := p.resolver.Resolve(*ep.TokenRef)
		if err != nil {
			summary.Error = fmt.Sprintf("resolve token: %v", err)
			return summary
		}
		tok := strings.TrimSpace(string(raw))
		authHeader = strings.TrimSpace(ep.AuthHeader)
		if authHeader == "" {
			authHeader = "Authorization"
			if !strings.HasPrefix(strings.ToLower(tok), "bearer ") {
				tok = "Bearer " + tok
			}
		}
		authVal = tok
	}

	base := strings.TrimRight(strings.TrimSpace(ep.APIURL), "/")
	pCtx, cancel := context.WithTimeout(ctx, defaultCellPollTimeout)
	defer cancel()

	var statusResp struct {
		Role     string `json:"role"`
		Driver   string `json:"driver"`
		Up       bool   `json:"up"`
		NodeName string `json:"nodeName"`
		Peers    int    `json:"peers"`
	}
	var routesResp struct {
		Routes []struct {
			RouteBrief
			SourceCIDRs []string `json:"sourceCidrs"`
			Stats       *struct {
				TotalConns int64 `json:"totalConns"`
				Errors     int64 `json:"errors"`
			} `json:"stats"`
		} `json:"routes"`
	}
	// Fetch both independent endpoints concurrently so per-cell latency is one round-trip.
	routesErr := make(chan error, 1)
	go func() {
		routesErr <- p.fetchJSON(pCtx, base+"/api/routes", authHeader, authVal, &routesResp)
	}()
	statusErr := p.fetchJSON(pCtx, base+"/api/status", authHeader, authVal, &statusResp)
	if statusErr != nil {
		cancel()
	}
	rErr := <-routesErr
	if statusErr != nil {
		summary.Error = statusErr.Error()
		return summary
	}

	if statusResp.Driver != "" {
		summary.Driver = statusResp.Driver
	}
	summary.Role = statusResp.Role
	summary.Up = statusResp.Up
	summary.NodeName = statusResp.NodeName
	summary.Peers = statusResp.Peers
	if summary.OverlayNetwork == "" {
		summary.OverlayNetwork = summary.Driver
	}

	if rErr != nil {
		summary.Error = rErr.Error()
		return summary
	}

	cidrSet := make(map[string]struct{})
	summary.Routes = make([]RouteBrief, 0, len(routesResp.Routes))
	for _, rt := range routesResp.Routes {
		summary.RoutesTotal++
		if rt.Enabled {
			summary.RoutesActive++
		}
		if rt.Reachable != nil {
			if *rt.Reachable {
				summary.ReachableRoutes++
			} else {
				summary.UnreachableRoutes++
			}
		}
		if rt.Stats != nil {
			summary.TotalConns += rt.Stats.TotalConns
			summary.TotalErrors += rt.Stats.Errors
		}
		for _, c := range rt.SourceCIDRs {
			cidrSet[c] = struct{}{}
		}
		summary.Routes = append(summary.Routes, rt.RouteBrief)
	}
	summary.SourceCIDRs = SortedKeys(cidrSet)
	return summary
}

// SortedKeys returns the keys of set in ascending order, or nil when set is empty.
func SortedKeys(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(set))
}

func (p *PollingSource) fetchJSON(
	ctx context.Context,
	url, authHeader, authVal string,
	out any,
) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	if authHeader != "" && authVal != "" {
		req.Header.Set(authHeader, authVal)
	}
	resp, err := p.httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// Drain a bounded prefix so the keep-alive connection can be reused for the next poll.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxCellResponseBytes+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > maxCellResponseBytes {
		return fmt.Errorf("response from %s exceeded %d bytes", url, maxCellResponseBytes)
	}
	return json.Unmarshal(raw, out)
}
