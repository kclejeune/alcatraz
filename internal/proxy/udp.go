package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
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
	defaultUDPIdleTimeout = 60 * time.Second
	maxUDPDatagramBytes   = 65535
)

type udpSession struct {
	key        string // clientAddr.String(), the sessions map key
	clientAddr net.Addr
	upstream   net.Conn
	startedAt  time.Time
	lastActive atomic.Int64
	bytesIn    atomic.Int64
	bytesOut   atomic.Int64
	spanCtx    context.Context
	span       trace.Span
	closeOnce  sync.Once
}

func (s *udpSession) touch() {
	s.lastActive.Store(time.Now().UnixNano())
}

// UDPRoute forwards datagrams between allowed consumer CIDRs and a single declared overlay UDP
// upstream.
type UDPRoute struct {
	cellName  string
	route     v1alpha1.RouteSpec
	bindAddr  string
	upstream  string // host:port, for audit
	allowlist *source.Allowlist
	dialer    *driver.Dialer
	limits    routeLimits
	auditor   *audit.Logger
	metrics   *metrics.Collector
	telemetry *telemetry.Provider
	logger    *slog.Logger

	mu       sync.Mutex
	pc       net.PacketConn
	sessions map[string]*udpSession
}

// NewUDPRoute constructs a UDPRoute for a declared UDP route spec.
func NewUDPRoute(
	cellName string,
	route v1alpha1.RouteSpec,
	bindAddr string,
	sources *v1alpha1.SourcePolicy,
	dialer *driver.Dialer,
	auditor *audit.Logger,
	m *metrics.Collector,
	tp *telemetry.Provider,
	logger *slog.Logger,
) (*UDPRoute, error) {
	allow, err := source.ParseAllowlist(sources.CIDRs)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	if tp == nil {
		tp = telemetry.NewNoop()
	}
	return &UDPRoute{
		cellName:  cellName,
		route:     route,
		bindAddr:  bindAddr,
		upstream:  upstreamAddr(route),
		allowlist: allow,
		dialer:    dialer,
		limits:    resolveLimits(route.Limits, defaultUDPIdleTimeout),
		auditor:   auditor,
		metrics:   m,
		telemetry: tp,
		logger:    logger.With("route", route.Name, "protocol", "udp"),
		sessions:  make(map[string]*udpSession),
	}, nil
}

// Listen binds the consumer-facing UDP socket.
func (u *UDPRoute) Listen(ctx context.Context) (net.Addr, error) {
	addr := net.JoinHostPort(u.bindAddr, strconv.Itoa(u.route.Listen.Port))
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen udp %s for route %q: %w", addr, u.route.Name, err)
	}
	u.mu.Lock()
	u.pc = pc
	u.mu.Unlock()
	u.logger.Info("listening", "addr", pc.LocalAddr().String())
	return pc.LocalAddr(), nil
}

// Serve forwards UDP datagrams until ctx is cancelled or Close is called.
func (u *UDPRoute) Serve(ctx context.Context) error {
	u.mu.Lock()
	pc := u.pc
	u.mu.Unlock()
	if pc == nil {
		return errors.New("udp route listener not started")
	}

	serveCtx, cancelServe := context.WithCancel(ctx)
	defer cancelServe()

	go func() {
		<-serveCtx.Done()
		_ = pc.Close()
	}()

	// Reap idle UDP sessions periodically.
	go u.reapLoop(serveCtx)

	buf := make([]byte, maxUDPDatagramBytes)
	for {
		n, clientAddr, err := pc.ReadFrom(buf)
		if err != nil {
			if serveCtx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			u.logger.Warn("udp read error", "error", err)
			continue
		}

		remoteIP, ok := source.AddrIP(clientAddr)
		if !ok || !u.allowlist.Contains(remoteIP) {
			continue
		}

		sess, err := u.getOrCreateSession(serveCtx, pc, clientAddr)
		if err != nil {
			u.logger.Warn("udp session open failed", "remote", clientAddr.String(), "error", err)
			continue
		}
		sess.touch()
		if wn, err := sess.upstream.Write(buf[:n]); err == nil {
			sess.bytesIn.Add(int64(wn))
		}
	}

	u.closeAllSessions("shutdown")
	return nil
}

func (u *UDPRoute) Close() error {
	u.mu.Lock()
	pc := u.pc
	u.mu.Unlock()
	if pc != nil {
		return pc.Close()
	}
	return nil
}

func (u *UDPRoute) getOrCreateSession(
	ctx context.Context,
	pc net.PacketConn,
	clientAddr net.Addr,
) (*udpSession, error) {
	key := clientAddr.String()
	u.mu.Lock()
	if s, ok := u.sessions[key]; ok {
		u.mu.Unlock()
		return s, nil
	}
	if len(u.sessions) >= u.limits.maxConns {
		u.mu.Unlock()
		return nil, fmt.Errorf("maxConns (%d) reached", u.limits.maxConns)
	}
	u.mu.Unlock()

	spanCtx, span := u.telemetry.Tracer().Start(
		ctx,
		"alcatraz.udp",
		trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(
			attribute.String("alcatraz.cell", u.cellName),
			attribute.String("alcatraz.route", u.route.Name),
			attribute.String("alcatraz.protocol", "udp"),
		),
	)

	dialCtx, cancel := context.WithTimeout(spanCtx, u.limits.dial)
	upstream, err := u.dialer.DialTarget(
		dialCtx,
		"udp",
		u.route.Upstream.Host,
		u.route.Upstream.Port,
	)
	cancel()
	if err != nil {
		span.SetStatus(codes.Error, "upstream_dial_failed")
		span.End()
		return nil, err
	}

	s := &udpSession{
		key:        key,
		clientAddr: clientAddr,
		upstream:   upstream,
		startedAt:  time.Now(),
		spanCtx:    spanCtx,
		span:       span,
	}
	s.touch()

	u.mu.Lock()
	if existing, ok := u.sessions[key]; ok {
		u.mu.Unlock()
		_ = upstream.Close()
		span.End()
		return existing, nil
	}
	u.sessions[key] = s
	u.mu.Unlock()

	go u.readUpstream(pc, s)
	return s, nil
}

func (u *UDPRoute) readUpstream(pc net.PacketConn, s *udpSession) {
	defer u.removeAndCloseSession(s, "closed")
	buf := make([]byte, maxUDPDatagramBytes)
	for {
		n, err := s.upstream.Read(buf)
		if err != nil {
			return
		}
		s.touch()
		if wn, err := pc.WriteTo(buf[:n], s.clientAddr); err == nil {
			s.bytesOut.Add(int64(wn))
		}
	}
}

func (u *UDPRoute) reapLoop(ctx context.Context) {
	interval := max(u.limits.idle/2, time.Second)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-u.limits.idle).UnixNano()
			var expired []*udpSession
			u.mu.Lock()
			for _, s := range u.sessions {
				if s.lastActive.Load() < cutoff {
					expired = append(expired, s)
				}
			}
			u.mu.Unlock()
			for _, s := range expired {
				u.removeAndCloseSession(s, "idle_timeout")
			}
		}
	}
}

func (u *UDPRoute) removeAndCloseSession(s *udpSession, reason string) {
	u.mu.Lock()
	if cur, ok := u.sessions[s.key]; ok && cur == s {
		delete(u.sessions, s.key)
	}
	u.mu.Unlock()

	s.closeOnce.Do(func() {
		_ = s.upstream.Close()
		bIn := s.bytesIn.Load()
		bOut := s.bytesOut.Load()
		s.span.SetAttributes(
			attribute.Int64("alcatraz.bytes_in", bIn),
			attribute.Int64("alcatraz.bytes_out", bOut),
			attribute.String("alcatraz.close_reason", reason),
		)
		s.span.End()

		recordConnEvent(s.spanCtx, u.metrics, u.auditor, "udp", reason, audit.Event{
			Cell:        u.cellName,
			Route:       u.route.Name,
			Source:      s.key,
			Upstream:    u.upstream,
			BytesIn:     bIn,
			BytesOut:    bOut,
			DurationMs:  time.Since(s.startedAt).Milliseconds(),
			CloseReason: reason,
		})
	})
}

func (u *UDPRoute) closeAllSessions(reason string) {
	u.mu.Lock()
	all := slices.Collect(maps.Values(u.sessions))
	u.mu.Unlock()
	for _, s := range all {
		u.removeAndCloseSession(s, reason)
	}
}
