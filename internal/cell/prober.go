package cell

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/driver"
	"github.com/kclejeune/alcatraz/internal/metrics"
)

const (
	defaultProbeInterval = 30 * time.Second
	defaultProbeTimeout  = 3 * time.Second
)

// ProbeResult captures the latest upstream reachability check for a route.
type ProbeResult struct {
	Reachable bool
	Error     string
}

// upstreamProber periodically dials routes with upstream.healthCheck.enabled: true through the
// overlay dialer, updating Prometheus metrics and exposing status to the Admin UI.
type upstreamProber struct {
	cellName  string
	dialer    *driver.Dialer
	collector *metrics.Collector
	logger    *slog.Logger

	mu      sync.RWMutex
	loops   map[string]probeLoop
	results map[string]ProbeResult
}

func newUpstreamProber(
	cellName string,
	dialer *driver.Dialer,
	collector *metrics.Collector,
	logger *slog.Logger,
) *upstreamProber {
	if logger == nil {
		logger = slog.Default()
	}
	return &upstreamProber{
		cellName:  cellName,
		dialer:    dialer,
		collector: collector,
		logger:    logger,
		results:   make(map[string]ProbeResult),
	}
}

type probeLoop struct {
	target v1alpha1.UpstreamSpec
	cancel context.CancelFunc
	done   chan struct{}
}

// Update and Stop are serialized by the route manager. Readers only lock results.
func (p *upstreamProber) Update(parent context.Context, routes []v1alpha1.RouteSpec) {
	if p.loops == nil {
		p.loops = map[string]probeLoop{}
	}
	wanted := map[string]v1alpha1.RouteSpec{}
	for _, r := range routes {
		if hc := r.Upstream.HealthCheck; hc != nil && hc.Enabled && p.dialer != nil {
			wanted[r.Name] = r
		}
	}
	for name, loop := range p.loops {
		if r, ok := wanted[name]; ok && reflect.DeepEqual(loop.target, r.Upstream) {
			delete(wanted, name)
			continue
		}
		loop.cancel()
		<-loop.done
		delete(p.loops, name)
		p.mu.Lock()
		delete(p.results, name)
		p.mu.Unlock()
		p.collector.RemoveProbe(p.cellName, name)
	}
	for name, r := range wanted {
		ctx, cancel := context.WithCancel(parent)
		done := make(chan struct{})
		p.loops[name] = probeLoop{r.Upstream, cancel, done}
		go func() { defer close(done); p.runRouteLoop(ctx, r) }()
	}
}
func (p *upstreamProber) Stop() { p.Update(context.Background(), nil) }

// Status returns the latest probe result for routeName, if one has run.
func (p *upstreamProber) Status(routeName string) (reachable bool, ok bool, errMsg string) {
	p.mu.RLock()
	res, exists := p.results[routeName]
	p.mu.RUnlock()
	if !exists {
		return false, false, ""
	}
	return res.Reachable, true, res.Error
}

func (p *upstreamProber) runRouteLoop(ctx context.Context, r v1alpha1.RouteSpec) {
	hc := r.Upstream.HealthCheck
	interval := hc.Interval.Duration
	if interval <= 0 {
		interval = defaultProbeInterval
	}
	timeout := hc.Timeout.Duration
	if timeout <= 0 {
		timeout = defaultProbeTimeout
	}

	probeOnce := func() {
		pCtx, cancel := context.WithTimeout(ctx, timeout)
		err := p.probeRoute(pCtx, r, hc.Path)
		cancel()

		res := ProbeResult{Reachable: err == nil}
		if err != nil {
			res.Error = err.Error()
		}
		p.mu.Lock()
		p.results[r.Name] = res
		p.mu.Unlock()
		p.collector.SetUpstreamReachable(p.cellName, r.Name, res.Reachable)
	}

	probeOnce()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			probeOnce()
		}
	}
}

func (p *upstreamProber) probeRoute(
	ctx context.Context,
	r v1alpha1.RouteSpec,
	httpPath string,
) error {
	conn, err := p.dialer.DialTarget(ctx, "tcp", r.Upstream.Host, r.Upstream.Port)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	if httpPath == "" {
		return nil
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	// Unblock in-flight I/O as soon as the probe is cancelled (e.g. on reconcile), not only at
	// the deadline, so Stop does not stall route reconciliation.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	hostHeader := net.JoinHostPort(r.Upstream.Host, strconv.Itoa(r.Upstream.Port))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+hostHeader+httpPath, nil)
	if err != nil {
		return fmt.Errorf("build probe request: %w", err)
	}
	req.Close = true
	if err := req.Write(conn); err != nil {
		return fmt.Errorf("write probe request: %w", err)
	}
	resp, err := http.ReadResponse(bufio.NewReaderSize(io.LimitReader(conn, 16<<10), 4096), req)
	if err != nil {
		return fmt.Errorf("read probe response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("upstream probe status %d", resp.StatusCode)
	}
	return nil
}
