package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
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
	cellName    string
	route       v1alpha1.RouteSpec
	bindAddr    string
	sources     *v1alpha1.SourcePolicy
	allowlist   *source.Allowlist
	dialer      *driver.Dialer
	maxConns    int
	dialTimeout time.Duration
	idleTimeout time.Duration
	auditor     *audit.Logger
	metrics     *metrics.Collector
	telemetry   *telemetry.Provider
	logger      *slog.Logger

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
	maxConns := defaultMaxConns
	dialTimeout := defaultDialTimeout
	idleTimeout := defaultUDPIdleTimeout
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
	return &UDPRoute{
		cellName:    cellName,
		route:       route,
		bindAddr:    bindAddr,
		sources:     sources,
		allowlist:   allow,
		dialer:      dialer,
		maxConns:    maxConns,
		dialTimeout: dialTimeout,
		idleTimeout: idleTimeout,
		auditor:     auditor,
		metrics:     m,
		telemetry:   tp,
		logger:      logger.With("route", route.Name, "protocol", "udp"),
		sessions:    make(map[string]*udpSession),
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
	if len(u.sessions) >= u.maxConns {
		u.mu.Unlock()
		return nil, fmt.Errorf("maxConns (%d) reached", u.maxConns)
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

	dialCtx, cancel := context.WithTimeout(spanCtx, u.dialTimeout)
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

	go u.readUpstream(key, pc, s)
	return s, nil
}

func (u *UDPRoute) readUpstream(key string, pc net.PacketConn, s *udpSession) {
	defer u.removeAndCloseSession(key, s, "closed")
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
	interval := u.idleTimeout / 2
	if interval < time.Second {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-u.idleTimeout).UnixNano()
			var expired []struct {
				key string
				s   *udpSession
			}
			u.mu.Lock()
			for k, s := range u.sessions {
				if s.lastActive.Load() < cutoff {
					expired = append(expired, struct {
						key string
						s   *udpSession
					}{k, s})
				}
			}
			u.mu.Unlock()
			for _, item := range expired {
				u.removeAndCloseSession(item.key, item.s, "idle_timeout")
			}
		}
	}
}

func (u *UDPRoute) removeAndCloseSession(key string, s *udpSession, reason string) {
	u.mu.Lock()
	if cur, ok := u.sessions[key]; ok && cur == s {
		delete(u.sessions, key)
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

		upstreamAddr := net.JoinHostPort(u.route.Upstream.Host, strconv.Itoa(u.route.Upstream.Port))
		if u.metrics != nil {
			u.metrics.RecordConnection(u.cellName, u.route.Name, "udp", reason, bIn, bOut)
		}
		if u.auditor != nil {
			traceID, spanID := telemetry.TraceIDs(s.spanCtx)
			u.auditor.Log(audit.Event{
				Timestamp:   time.Now().UTC(),
				Cell:        u.cellName,
				Route:       u.route.Name,
				Source:      s.clientAddr.String(),
				Upstream:    upstreamAddr,
				BytesIn:     bIn,
				BytesOut:    bOut,
				DurationMs:  time.Since(s.startedAt).Milliseconds(),
				CloseReason: reason,
				TraceID:     traceID,
				SpanID:      spanID,
			})
		}
	})
}

func (u *UDPRoute) closeAllSessions(reason string) {
	u.mu.Lock()
	all := make([]struct {
		key string
		s   *udpSession
	}, 0, len(u.sessions))
	for k, s := range u.sessions {
		all = append(all, struct {
			key string
			s   *udpSession
		}{k, s})
	}
	u.mu.Unlock()
	for _, item := range all {
		u.removeAndCloseSession(item.key, item.s, reason)
	}
}
