package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/audit"
	"github.com/kclejeune/alcatraz/internal/driver"
	"github.com/kclejeune/alcatraz/internal/metrics"
	"github.com/kclejeune/alcatraz/internal/source"
	"github.com/kclejeune/alcatraz/internal/telemetry"
)

const (
	defaultMaxConns    = 1024
	defaultDialTimeout = 10 * time.Second
	defaultIdleTimeout = 5 * time.Minute
)

// routeLimits holds a route's effective limits with defaults applied.
type routeLimits struct {
	maxConns            int
	dial                time.Duration
	idle                time.Duration
	respHeader          time.Duration
	readTimeout         time.Duration
	requestTimeout      time.Duration
	maxHeaderBytes      int
	maxRequestBodyBytes int64
}

// resolveLimits applies defaults to any unset field of l. defaultIdle differs per protocol.
func resolveLimits(l *v1alpha1.RouteLimits, defaultIdle time.Duration) routeLimits {
	rl := routeLimits{
		maxConns:       defaultMaxConns,
		dial:           defaultDialTimeout,
		idle:           defaultIdle,
		respHeader:     defaultResponseHeaderTimeout,
		maxHeaderBytes: defaultMaxHeaderBytes,
	}
	if l == nil {
		return rl
	}
	if l.MaxConns > 0 {
		rl.maxConns = l.MaxConns
	}
	if l.DialTimeout.Duration > 0 {
		rl.dial = l.DialTimeout.Duration
	}
	if l.IdleTimeout.Duration > 0 {
		rl.idle = l.IdleTimeout.Duration
	}
	if l.ResponseHeaderTimeout.Duration > 0 {
		rl.respHeader = l.ResponseHeaderTimeout.Duration
	}
	if l.MaxHeaderBytes > 0 {
		rl.maxHeaderBytes = l.MaxHeaderBytes
	}
	// These are opt-in: zero leaves them disabled.
	rl.readTimeout = l.ReadTimeout.Duration
	rl.requestTimeout = l.RequestTimeout.Duration
	rl.maxRequestBodyBytes = l.MaxRequestBodyBytes
	return rl
}

// ListenRoute binds the consumer-facing TCP socket for route on bindAddr.
func ListenRoute(
	ctx context.Context,
	bindAddr string,
	route v1alpha1.RouteSpec,
) (net.Listener, error) {
	addr := net.JoinHostPort(bindAddr, strconv.Itoa(route.Listen.Port))
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s for route %q: %w", addr, route.Name, err)
	}
	return ln, nil
}

// streamRoute holds the listener lifecycle, limits, and observability shared by byte-stream routes
// (TCP and TLS passthrough).
type streamRoute struct {
	cellName  string
	protocol  string
	route     v1alpha1.RouteSpec
	bindAddr  string
	upstream  string // host:port, for audit
	sources   *v1alpha1.SourcePolicy
	dialer    *driver.Dialer
	limits    routeLimits
	auditor   *audit.Logger
	metrics   *metrics.Collector
	telemetry *telemetry.Provider
	logger    *slog.Logger

	mu       sync.Mutex
	listener net.Listener
}

func newStreamRoute(
	protocol string,
	cellName string,
	route v1alpha1.RouteSpec,
	bindAddr string,
	sources *v1alpha1.SourcePolicy,
	dialer *driver.Dialer,
	auditor *audit.Logger,
	m *metrics.Collector,
	tp *telemetry.Provider,
	logger *slog.Logger,
) *streamRoute {
	if logger == nil {
		logger = slog.Default()
	}
	if tp == nil {
		tp = telemetry.NewNoop()
	}
	return &streamRoute{
		cellName:  cellName,
		protocol:  protocol,
		route:     route,
		bindAddr:  bindAddr,
		upstream:  upstreamAddr(route),
		sources:   sources,
		dialer:    dialer,
		limits:    resolveLimits(route.Limits, defaultIdleTimeout),
		auditor:   auditor,
		metrics:   m,
		telemetry: tp,
		logger:    logger.With("route", route.Name, "protocol", protocol),
	}
}

// Listen binds the consumer-facing TCP socket and returns the bound address.
func (s *streamRoute) Listen(ctx context.Context) (net.Addr, error) {
	rawLn, err := ListenRoute(ctx, s.bindAddr, s.route)
	if err != nil {
		return nil, err
	}
	return s.ListenWith(rawLn)
}

// ListenWith wraps an externally bound listener (such as an overlay listener) with source CIDR /
// PROXY v2 enforcement and attaches it to the route.
func (s *streamRoute) ListenWith(rawLn net.Listener) (net.Addr, error) {
	wrapped, err := source.WrapListener(rawLn, s.sources)
	if err != nil {
		_ = rawLn.Close()
		return nil, err
	}
	s.mu.Lock()
	s.listener = wrapped
	s.mu.Unlock()
	s.logger.Info("listening", "addr", rawLn.Addr().String())
	return rawLn.Addr(), nil
}

// Close stops accepting new connections on this route.
func (s *streamRoute) Close() error {
	s.mu.Lock()
	ln := s.listener
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *streamRoute) serve(ctx context.Context, handle func(context.Context, net.Conn)) error {
	s.mu.Lock()
	ln := s.listener
	s.mu.Unlock()
	if ln == nil {
		return fmt.Errorf("%s route listener not started", s.protocol)
	}
	ServeConns(ctx, ln, s.limits.maxConns, s.logger, handle)
	return nil
}

// upstreamAddr returns the route's upstream as host:port.
func upstreamAddr(route v1alpha1.RouteSpec) string {
	return net.JoinHostPort(route.Upstream.Host, strconv.Itoa(route.Upstream.Port))
}

func (s *streamRoute) startSpan(ctx context.Context) (context.Context, trace.Span) {
	return s.telemetry.Tracer().Start(
		ctx,
		"alcatraz."+s.protocol,
		trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(
			attribute.String("alcatraz.cell", s.cellName),
			attribute.String("alcatraz.route", s.route.Name),
			attribute.String("alcatraz.protocol", s.protocol),
		),
	)
}

func (s *streamRoute) dialUpstream(ctx context.Context) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, s.limits.dial)
	defer cancel()
	return s.dialer.DialTarget(dialCtx, "tcp", s.route.Upstream.Host, s.route.Upstream.Port)
}

// recordAudit emits the connection metric and audit event for a finished (or rejected) client.
func (s *streamRoute) recordAudit(
	ctx context.Context,
	start time.Time,
	client net.Conn,
	proxyIP string,
	bytesIn, bytesOut int64,
	reason string,
) {
	recordConnEvent(ctx, s.metrics, s.auditor, s.protocol, reason, audit.Event{
		Cell:        s.cellName,
		Route:       s.route.Name,
		Source:      client.RemoteAddr().String(),
		Proxy:       proxyIP,
		Upstream:    s.upstream,
		BytesIn:     bytesIn,
		BytesOut:    bytesOut,
		DurationMs:  time.Since(start).Milliseconds(),
		CloseReason: reason,
	})
}

// recordConnEvent records the connection metric (labelled with metricLabel) and logs ev to the
// auditor, stamping it with the current time and the trace/span IDs from ctx.
func recordConnEvent(
	ctx context.Context,
	m *metrics.Collector,
	a *audit.Logger,
	protocol, metricLabel string,
	ev audit.Event,
) {
	if m != nil {
		m.RecordConnection(ev.Cell, ev.Route, protocol, metricLabel, ev.BytesIn, ev.BytesOut)
	}
	if a != nil {
		ev.Timestamp = time.Now().UTC()
		ev.TraceID, ev.SpanID = telemetry.TraceIDs(ctx)
		a.Log(ev)
	}
}

// ServeConns accepts connections from ln until ctx is cancelled or ln is closed, running handle
// for each in its own goroutine with at most maxConns in flight. Connections over the cap are
// closed immediately. It returns after all in-flight handlers finish.
func ServeConns(
	ctx context.Context,
	ln net.Listener,
	maxConns int,
	logger *slog.Logger,
	handle func(context.Context, net.Conn),
) {
	sem := make(chan struct{}, maxConns)
	var wg sync.WaitGroup

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			logger.Warn("accept error", "error", err)
			continue
		}

		select {
		case sem <- struct{}{}:
		default:
			logger.Warn("rejected connection: maxConns reached", "maxConns", maxConns)
			_ = conn.Close()
			continue
		}

		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() { <-sem }()
			handle(ctx, c)
		}(conn)
	}

	wg.Wait()
}

// splice copies bytes in both directions between client and upstream with an idle timeout,
// half-closing each side when its source reaches EOF and closing both if ctx is cancelled. It
// returns the bytes copied client->upstream (in) and upstream->client (out).
func splice(ctx context.Context, client, upstream net.Conn, idle time.Duration) (in, out int64) {
	stop := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stop()

	cConn := &idleConn{Conn: client, timeout: idle}
	uConn := &idleConn{Conn: upstream, timeout: idle}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		in, _ = io.Copy(uConn, cConn)
		_ = closeWrite(upstream)
	}()
	go func() {
		defer wg.Done()
		out, _ = io.Copy(cConn, uConn)
		_ = closeWrite(client)
	}()
	wg.Wait()
	return in, out
}

// closeWrite half-closes c's write side if it supports it.
func closeWrite(c net.Conn) error {
	if hc, ok := c.(interface{ CloseWrite() error }); ok {
		return hc.CloseWrite()
	}
	return nil
}

// idleConn refreshes read/write deadlines on activity to enforce idle timeouts.
type idleConn struct {
	net.Conn
	timeout time.Duration
}

func (c *idleConn) Read(p []byte) (int, error) {
	if c.timeout > 0 {
		_ = c.SetReadDeadline(time.Now().Add(c.timeout))
	}
	return c.Conn.Read(p)
}

func (c *idleConn) Write(p []byte) (int, error) {
	if c.timeout > 0 {
		_ = c.SetWriteDeadline(time.Now().Add(c.timeout))
	}
	return c.Conn.Write(p)
}
