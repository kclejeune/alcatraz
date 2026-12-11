package source

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
)

const (
	defaultCrowdSecPollInterval = 15 * time.Second
	maxCrowdSecStreamBytes      = 4 << 20 // 4 MiB cap on LAPI stream responses
)

type crowdSecDecision struct {
	Type  string `json:"type"`
	Scope string `json:"scope"`
	Value string `json:"value"`
}

type crowdSecStreamResponse struct {
	New     []crowdSecDecision `json:"new"`
	Deleted []crowdSecDecision `json:"deleted"`
}

// CrowdSecBouncer polls a CrowdSec LAPI /v1/decisions/stream endpoint and maintains an in-memory
// set of banned IP addresses and CIDR ranges checked alongside sources.cidrs.
type CrowdSecBouncer struct {
	lapiURL      string
	apiKey       string
	pollInterval time.Duration
	failClosed   bool
	httpCli      *http.Client
	logger       *slog.Logger

	mu       sync.RWMutex
	synced   bool
	ips      map[netip.Addr]struct{}
	prefixes map[netip.Prefix]struct{}

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewCrowdSecBouncer constructs and starts a CrowdSec LAPI stream bouncer. Call Close() to stop
// background polling.
func NewCrowdSecBouncer(
	cfg *v1alpha1.CrowdSecConfig,
	apiKey string,
	httpCli *http.Client,
	logger *slog.Logger,
) (*CrowdSecBouncer, error) {
	if cfg == nil || !cfg.Enabled {
		return nil, errors.New("crowdsec config is not enabled")
	}
	apiKey = strings.TrimSpace(apiKey)
	if apiKey == "" {
		return nil, errors.New("crowdsec api key must be non-empty")
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.LAPIURL), "/")
	if baseURL == "" {
		return nil, errors.New("crowdsec lapiURL is required")
	}
	interval := cfg.PollInterval.Duration
	if interval <= 0 {
		interval = defaultCrowdSecPollInterval
	}
	if httpCli == nil {
		httpCli = &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return errors.New("crowdsec LAPI redirects are not permitted")
			},
		}
	}
	if logger == nil {
		logger = slog.Default()
	}

	ctx, cancel := context.WithCancel(context.Background())
	b := &CrowdSecBouncer{
		lapiURL:      baseURL,
		apiKey:       apiKey,
		pollInterval: interval,
		failClosed:   cfg.FailClosed,
		httpCli:      httpCli,
		logger:       logger,
		ips:          make(map[netip.Addr]struct{}),
		prefixes:     make(map[netip.Prefix]struct{}),
		cancel:       cancel,
	}

	// Perform an initial startup sync synchronously (bounded by httpCli.Timeout) so bans are active
	// immediately if the LAPI is reachable.
	if err := b.pollOnce(ctx, true); err != nil {
		b.logger.Warn("initial crowdsec LAPI sync failed", "error", err)
	}

	b.wg.Add(1)
	go b.pollLoop(ctx)
	return b, nil
}

// IsBanned reports whether addr is currently banned by an active CrowdSec decision (or fails
// closed if FailClosed is set and the initial LAPI sync has not yet succeeded).
func (b *CrowdSecBouncer) IsBanned(addr netip.Addr) bool {
	if b == nil {
		return false
	}
	return b.IsBannedWithPolicy(addr, b.failClosed)
}

// IsBannedWithPolicy checks whether addr is banned using the caller's failClosed override
// while sharing a single LAPI stream cache across routes using the same bouncer credential.
func (b *CrowdSecBouncer) IsBannedWithPolicy(addr netip.Addr, failClosed bool) bool {
	if b == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	b.mu.RLock()
	defer b.mu.RUnlock()
	if !b.synced {
		return failClosed
	}
	if _, banned := b.ips[addr]; banned {
		return true
	}
	for pfx := range b.prefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// Close stops background polling and waits for the poller goroutine to exit.
func (b *CrowdSecBouncer) Close() {
	if b == nil {
		return
	}
	if b.cancel != nil {
		b.cancel()
	}
	b.wg.Wait()
}

func (b *CrowdSecBouncer) markNeedsResync() {
	b.mu.Lock()
	b.synced = false
	b.mu.Unlock()
}

func (b *CrowdSecBouncer) pollLoop(ctx context.Context) {
	defer b.wg.Done()
	ticker := time.NewTicker(b.pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			b.mu.RLock()
			needStartup := !b.synced
			b.mu.RUnlock()
			if err := b.pollOnce(ctx, needStartup); err != nil && ctx.Err() == nil {
				b.logger.Warn("crowdsec LAPI poll failed", "error", err)
			}
		}
	}
}

func (b *CrowdSecBouncer) pollOnce(ctx context.Context, startup bool) error {
	endpoint := b.lapiURL + "/v1/decisions/stream?startup=false"
	if startup {
		endpoint = b.lapiURL + "/v1/decisions/stream?startup=true"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Api-Key", b.apiKey)

	resp, err := b.httpCli.Do(req)
	if err != nil {
		b.markNeedsResync()
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b.markNeedsResync()
		return fmt.Errorf("crowdsec LAPI returned status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxCrowdSecStreamBytes+1))
	if err != nil {
		b.markNeedsResync()
		return err
	}
	if int64(len(raw)) > maxCrowdSecStreamBytes {
		b.markNeedsResync()
		return fmt.Errorf("crowdsec stream exceeded %d bytes", maxCrowdSecStreamBytes)
	}
	var stream crowdSecStreamResponse
	if err := json.Unmarshal(raw, &stream); err != nil {
		b.markNeedsResync()
		return fmt.Errorf("decode crowdsec stream: %w", err)
	}

	// Parse outside the lock so request-path IsBanned readers are only blocked for map updates.
	delIPs, delPfxs := banTargets(stream.Deleted)
	newIPs, newPfxs := banTargets(stream.New)

	b.mu.Lock()
	defer b.mu.Unlock()
	if startup {
		b.ips = make(map[netip.Addr]struct{}, len(newIPs))
		b.prefixes = make(map[netip.Prefix]struct{}, len(newPfxs))
	}
	for _, ip := range delIPs {
		delete(b.ips, ip)
	}
	for _, pfx := range delPfxs {
		delete(b.prefixes, pfx)
	}
	for _, ip := range newIPs {
		b.ips[ip] = struct{}{}
	}
	for _, pfx := range newPfxs {
		b.prefixes[pfx] = struct{}{}
	}
	b.synced = true
	return nil
}

// banTargets extracts the IPs and masked prefixes from "ban" decisions, skipping other types and
// unparseable values.
func banTargets(ds []crowdSecDecision) (ips []netip.Addr, pfxs []netip.Prefix) {
	for _, d := range ds {
		if !strings.EqualFold(d.Type, "ban") {
			continue
		}
		ip, pfx, ok := parseCrowdSecTarget(d.Value)
		switch {
		case !ok:
		case ip.IsValid():
			ips = append(ips, ip)
		case pfx.IsValid():
			pfxs = append(pfxs, pfx)
		}
	}
	return ips, pfxs
}

func parseCrowdSecTarget(val string) (netip.Addr, netip.Prefix, bool) {
	val = strings.TrimSpace(val)
	if val == "" {
		return netip.Addr{}, netip.Prefix{}, false
	}
	if strings.Contains(val, "/") {
		pfx, err := netip.ParsePrefix(val)
		if err != nil {
			return netip.Addr{}, netip.Prefix{}, false
		}
		return netip.Addr{}, unmapPrefix(pfx).Masked(), true
	}
	ip, err := netip.ParseAddr(val)
	if err != nil {
		return netip.Addr{}, netip.Prefix{}, false
	}
	return ip.Unmap(), netip.Prefix{}, true
}
