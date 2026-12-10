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
	"go.opentelemetry.io/otel/codes"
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

// TCPRoute serves a single declared L4 TCP route with on-accept source CIDR / PROXY v2 enforcement.
type TCPRoute struct {
	cellName    string
	route       v1alpha1.RouteSpec
	bindAddr    string
	sources     *v1alpha1.SourcePolicy
	dialer      *driver.Dialer
	maxConns    int
	dialTimeout time.Duration
	idleTimeout time.Duration
	auditor     *audit.Logger
	metrics     *metrics.Collector
	telemetry   *telemetry.Provider
	logger      *slog.Logger

	mu       sync.Mutex
	listener net.Listener
}

// NewTCPRoute constructs a TCPRoute for the given route spec.
func NewTCPRoute(
	cellName string,
	route v1alpha1.RouteSpec,
	bindAddr string,
	sources *v1alpha1.SourcePolicy,
	dialer *driver.Dialer,
	auditor *audit.Logger,
	m *metrics.Collector,
	tp *telemetry.Provider,
	logger *slog.Logger,
) *TCPRoute {
	maxConns := defaultMaxConns
	dialTimeout := defaultDialTimeout
	idleTimeout := defaultIdleTimeout
	if route.Limits != nil {
		if route.Limits.MaxConns > 0 {
			maxConns = route.Limits.MaxConns
		}
		if route.Limits.DialTimeout.Duration > 0 {
			dialTimeout = route.Limits.DialTimeout.Duration
		}
		if route.Limits.IdleTimeout.Duration > 0 {
			idleTimeout = route.Limits.IdleTimeout.Duration
		}
	}
	if logger == nil {
		logger = slog.Default()
	}
	if tp == nil {
		tp = telemetry.NewNoop()
	}
	return &TCPRoute{
		cellName:    cellName,
		route:       route,
		bindAddr:    bindAddr,
		sources:     sources,
		dialer:      dialer,
		maxConns:    maxConns,
		dialTimeout: dialTimeout,
		idleTimeout: idleTimeout,
		auditor:     auditor,
		metrics:     m,
		telemetry:   tp,
		logger:      logger.With("route", route.Name, "protocol", "tcp"),
	}
}

// Listen binds the consumer-facing TCP socket and returns the bound address.
func (t *TCPRoute) Listen(ctx context.Context) (net.Addr, error) {
	addr := net.JoinHostPort(t.bindAddr, strconv.Itoa(t.route.Listen.Port))
	var lc net.ListenConfig
	rawLn, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s for route %q: %w", addr, t.route.Name, err)
	}
	return t.ListenWith(rawLn)
}

// ListenWith wraps an externally bound listener (such as an overlay listener) with source CIDR
// enforcement and attaches it to the route.
func (t *TCPRoute) ListenWith(rawLn net.Listener) (net.Addr, error) {
	wrapped, err := source.WrapListener(rawLn, t.sources)
	if err != nil {
		_ = rawLn.Close()
		return nil, err
	}
	t.mu.Lock()
	t.listener = wrapped
	t.mu.Unlock()
	t.logger.Info("listening", "addr", rawLn.Addr().String())
	return rawLn.Addr(), nil
}

// Serve accepts connections until ctx is cancelled or Close is called.
func (t *TCPRoute) Serve(ctx context.Context) error {
	t.mu.Lock()
	ln := t.listener
	t.mu.Unlock()
	if ln == nil {
		return errors.New("tcp route listener not started")
	}

	sem := make(chan struct{}, t.maxConns)
	var wg sync.WaitGroup

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			if ctx.Err() != nil || errors.Is(acceptErr, net.ErrClosed) {
				break
			}
			t.logger.Warn("accept error", "error", acceptErr)
			continue
		}

		select {
		case sem <- struct{}{}:
		default:
			t.logger.Warn("rejected connection: maxConns reached", "maxConns", t.maxConns)
			_ = conn.Close()
			continue
		}

		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() { <-sem }()
			t.handleConn(ctx, c)
		}(conn)
	}

	wg.Wait()
	return nil //nolint:nilerr // clean shutdown on ctx cancel or closed listener
}

// Close stops accepting new connections on this route.
func (t *TCPRoute) Close() error {
	t.mu.Lock()
	ln := t.listener
	t.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (t *TCPRoute) handleConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	start := time.Now()
	upstreamAddr := net.JoinHostPort(t.route.Upstream.Host, strconv.Itoa(t.route.Upstream.Port))
	proxyIP := extractProxyIP(client)

	spanCtx, span := t.telemetry.Tracer().Start(
		ctx,
		"alcatraz.tcp",
		trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(
			attribute.String("alcatraz.cell", t.cellName),
			attribute.String("alcatraz.route", t.route.Name),
			attribute.String("alcatraz.protocol", "tcp"),
		),
	)
	defer span.End()

	dialCtx, cancel := context.WithTimeout(spanCtx, t.dialTimeout)
	defer cancel()

	upstream, err := t.dialer.DialTarget(
		dialCtx,
		"tcp",
		t.route.Upstream.Host,
		t.route.Upstream.Port,
	)
	if err != nil {
		span.SetStatus(codes.Error, "upstream_dial_failed")
		t.logger.Warn(
			"upstream dial failed",
			"remote", client.RemoteAddr().String(),
			"upstream", upstreamAddr,
			"error", err,
		)
		t.recordAudit(
			spanCtx,
			start,
			client.RemoteAddr().String(),
			proxyIP,
			upstreamAddr,
			0,
			0,
			"upstream_dial_failed",
		)
		return
	}
	defer upstream.Close()

	cConn := &idleConn{Conn: client, timeout: t.idleTimeout}
	uConn := &idleConn{Conn: upstream, timeout: t.idleTimeout}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = client.Close()
			_ = upstream.Close()
		case <-done:
		}
	}()

	var bytesIn, bytesOut int64
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		n, _ := io.Copy(uConn, cConn)
		bytesIn = n
		closeWrite(upstream)
	}()
	go func() {
		defer wg.Done()
		n, _ := io.Copy(cConn, uConn)
		bytesOut = n
		closeWrite(client)
	}()

	wg.Wait()
	span.SetAttributes(
		attribute.Int64("alcatraz.bytes_in", bytesIn),
		attribute.Int64("alcatraz.bytes_out", bytesOut),
		attribute.String("alcatraz.close_reason", "closed"),
	)
	t.recordAudit(
		spanCtx,
		start,
		client.RemoteAddr().String(),
		proxyIP,
		upstreamAddr,
		bytesIn,
		bytesOut,
		"closed",
	)
}

func (t *TCPRoute) recordAudit(
	ctx context.Context,
	start time.Time,
	src, proxyIP, upstream string,
	bytesIn, bytesOut int64,
	reason string,
) {
	if t.metrics != nil {
		t.metrics.RecordConnection(t.cellName, t.route.Name, "tcp", reason, bytesIn, bytesOut)
	}
	if t.auditor != nil {
		traceID, spanID := telemetry.TraceIDs(ctx)
		t.auditor.Log(audit.Event{
			Timestamp:   time.Now().UTC(),
			Cell:        t.cellName,
			Route:       t.route.Name,
			Source:      src,
			Proxy:       proxyIP,
			Upstream:    upstream,
			BytesIn:     bytesIn,
			BytesOut:    bytesOut,
			DurationMs:  time.Since(start).Milliseconds(),
			CloseReason: reason,
			TraceID:     traceID,
			SpanID:      spanID,
		})
	}
}

func closeWrite(c net.Conn) {
	type halfCloser interface {
		CloseWrite() error
	}
	if hc, ok := c.(halfCloser); ok {
		_ = hc.CloseWrite()
	}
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
