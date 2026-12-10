package proxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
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

const sniReadTimeout = 5 * time.Second

// TLSPassthroughRoute validates the ClientHello SNI without terminating TLS and splices
// the raw TLS stream to the declared overlay upstream.
type TLSPassthroughRoute struct {
	cellName    string
	route       v1alpha1.RouteSpec
	bindAddr    string
	sources     *v1alpha1.SourcePolicy
	allowedSNIs []string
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

// NewTLSPassthroughRoute constructs a TLSPassthroughRoute.
func NewTLSPassthroughRoute(
	cellName string,
	route v1alpha1.RouteSpec,
	bindAddr string,
	sources *v1alpha1.SourcePolicy,
	dialer *driver.Dialer,
	auditor *audit.Logger,
	m *metrics.Collector,
	tp *telemetry.Provider,
	logger *slog.Logger,
) *TLSPassthroughRoute {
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
	snis := make([]string, 0, len(route.Listen.SNI))
	for _, s := range route.Listen.SNI {
		snis = append(snis, strings.ToLower(strings.TrimSpace(s)))
	}
	if logger == nil {
		logger = slog.Default()
	}
	if tp == nil {
		tp = telemetry.NewNoop()
	}
	return &TLSPassthroughRoute{
		cellName:    cellName,
		route:       route,
		bindAddr:    bindAddr,
		sources:     sources,
		allowedSNIs: snis,
		dialer:      dialer,
		maxConns:    maxConns,
		dialTimeout: dialTimeout,
		idleTimeout: idleTimeout,
		auditor:     auditor,
		metrics:     m,
		telemetry:   tp,
		logger:      logger.With("route", route.Name, "protocol", "tls-passthrough"),
	}
}

func (r *TLSPassthroughRoute) Listen(ctx context.Context) (net.Addr, error) {
	addr := net.JoinHostPort(r.bindAddr, strconv.Itoa(r.route.Listen.Port))
	var lc net.ListenConfig
	rawLn, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s for route %q: %w", addr, r.route.Name, err)
	}
	return r.ListenWith(rawLn)
}

// ListenWith wraps an externally-supplied listener (for example, an overlay-listener cell's
// overlay TCP listener) with source policy enforcement.
func (r *TLSPassthroughRoute) ListenWith(rawLn net.Listener) (net.Addr, error) {
	wrapped, err := source.WrapListener(rawLn, r.sources)
	if err != nil {
		_ = rawLn.Close()
		return nil, err
	}
	r.mu.Lock()
	r.listener = wrapped
	r.mu.Unlock()
	r.logger.Info("listening", "addr", rawLn.Addr().String())
	return rawLn.Addr(), nil
}

// HandleConn handles a single accepted TLS-passthrough connection (used by SNIMux).
func (r *TLSPassthroughRoute) HandleConn(ctx context.Context, client net.Conn) {
	r.handleConn(ctx, client)
}

func (r *TLSPassthroughRoute) Serve(ctx context.Context) error {
	r.mu.Lock()
	ln := r.listener
	r.mu.Unlock()
	if ln == nil {
		return errors.New("tls-passthrough listener not started")
	}

	sem := make(chan struct{}, r.maxConns)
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
			r.logger.Warn("accept error", "error", acceptErr)
			continue
		}

		select {
		case sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}

		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() { <-sem }()
			r.handleConn(ctx, c)
		}(conn)
	}

	wg.Wait()
	return nil //nolint:nilerr // clean shutdown on ctx cancel or closed listener
}

func (r *TLSPassthroughRoute) Close() error {
	r.mu.Lock()
	ln := r.listener
	r.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (r *TLSPassthroughRoute) handleConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	start := time.Now()
	upstreamAddr := net.JoinHostPort(r.route.Upstream.Host, strconv.Itoa(r.route.Upstream.Port))
	proxyIP := extractProxyIP(client)

	spanCtx, span := r.telemetry.Tracer().Start(
		ctx,
		"alcatraz.tls-passthrough",
		trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(
			attribute.String("alcatraz.cell", r.cellName),
			attribute.String("alcatraz.route", r.route.Name),
			attribute.String("alcatraz.protocol", "tls-passthrough"),
		),
	)
	defer span.End()

	_ = client.SetReadDeadline(time.Now().Add(sniReadTimeout))
	sni, peeked, err := readClientHelloSNI(client)
	_ = client.SetReadDeadline(time.Time{})
	if err != nil {
		span.SetStatus(codes.Error, "invalid_client_hello")
		r.recordAudit(
			spanCtx,
			start,
			client.RemoteAddr().String(),
			proxyIP,
			upstreamAddr,
			0,
			0,
			"invalid_client_hello",
		)
		return
	}
	span.SetAttributes(attribute.String("tls.sni", sni))
	if !slices.Contains(r.allowedSNIs, strings.ToLower(sni)) {
		span.SetStatus(codes.Error, "sni_rejected")
		r.logger.Warn(
			"rejected tls-passthrough connection: unlisted SNI",
			"sni",
			sni,
			"remote",
			client.RemoteAddr().String(),
		)
		r.recordAudit(
			spanCtx,
			start,
			client.RemoteAddr().String(),
			proxyIP,
			upstreamAddr,
			0,
			0,
			"sni_rejected",
		)
		return
	}

	dialCtx, cancel := context.WithTimeout(spanCtx, r.dialTimeout)
	defer cancel()

	upstream, err := r.dialer.DialTarget(
		dialCtx,
		"tcp",
		r.route.Upstream.Host,
		r.route.Upstream.Port,
	)
	if err != nil {
		span.SetStatus(codes.Error, "upstream_dial_failed")
		r.recordAudit(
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

	_ = upstream.SetWriteDeadline(time.Now().Add(r.dialTimeout))
	if _, err := upstream.Write(peeked); err != nil {
		span.SetStatus(codes.Error, "upstream_write_failed")
		r.recordAudit(
			spanCtx,
			start,
			client.RemoteAddr().String(),
			proxyIP,
			upstreamAddr,
			0,
			0,
			"upstream_write_failed",
		)
		return
	}
	_ = upstream.SetWriteDeadline(time.Time{})

	cConn := &idleConn{Conn: client, timeout: r.idleTimeout}
	uConn := &idleConn{Conn: upstream, timeout: r.idleTimeout}

	var bytesIn, bytesOut int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(uConn, cConn)
		bytesIn = int64(len(peeked)) + n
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
	r.recordAudit(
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

func (r *TLSPassthroughRoute) recordAudit(
	ctx context.Context,
	start time.Time,
	src, proxyIP, upstream string,
	bytesIn, bytesOut int64,
	reason string,
) {
	if r.metrics != nil {
		r.metrics.RecordConnection(
			r.cellName,
			r.route.Name,
			"tls-passthrough",
			reason,
			bytesIn,
			bytesOut,
		)
	}
	if r.auditor != nil {
		traceID, spanID := telemetry.TraceIDs(ctx)
		r.auditor.Log(audit.Event{
			Timestamp:   time.Now().UTC(),
			Cell:        r.cellName,
			Route:       r.route.Name,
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

const maxClientHelloBytes = 64 << 10 // 64 KiB cap for PQ multi-record ClientHellos

// readClientHelloSNI reads one or more TLS handshake records until a complete ClientHello
// message is reassembled, parses the SNI extension (0x0000), and returns the exact raw bytes
// read from the wire for transparent replay to the upstream.
func readClientHelloSNI(r io.Reader) (string, []byte, error) {
	var raw bytes.Buffer
	var handshake []byte
	expectedLen := 0

	for {
		var recHdr [5]byte
		if _, err := io.ReadFull(r, recHdr[:]); err != nil {
			return "", nil, err
		}
		if recHdr[0] != 0x16 { // Handshake record
			return "", nil, errors.New("not a TLS handshake record")
		}
		recLen := int(binary.BigEndian.Uint16(recHdr[3:5]))
		if recLen == 0 || recLen > 16384 {
			return "", nil, fmt.Errorf("invalid TLS record length %d", recLen)
		}
		if len(handshake)+recLen > maxClientHelloBytes {
			return "", nil, fmt.Errorf(
				"TLS ClientHello exceeds %d bytes",
				maxClientHelloBytes,
			)
		}
		body := make([]byte, recLen)
		if _, err := io.ReadFull(r, body); err != nil {
			return "", nil, err
		}
		raw.Write(recHdr[:])
		raw.Write(body)
		handshake = append(handshake, body...)

		if expectedLen == 0 && len(handshake) >= 4 {
			if handshake[0] != 0x01 {
				return "", nil, errors.New("not a TLS ClientHello")
			}
			msgLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
			expectedLen = 4 + msgLen
			if expectedLen > maxClientHelloBytes {
				return "", nil, fmt.Errorf(
					"TLS ClientHello length %d exceeds %d bytes",
					expectedLen,
					maxClientHelloBytes,
				)
			}
		}
		if expectedLen > 0 && len(handshake) >= expectedLen {
			break
		}
	}

	sni, err := parseClientHelloSNI(handshake[:expectedLen])
	if err != nil {
		return "", nil, err
	}
	return sni, raw.Bytes(), nil
}

func parseClientHelloSNI(b []byte) (string, error) {
	// Handshake header: type (1) + length (3)
	if len(b) < 4 || b[0] != 0x01 {
		return "", errors.New("not a TLS ClientHello")
	}
	p := 4
	// Legacy version (2) + Random (32)
	if len(b) < p+34 {
		return "", errors.New("truncated ClientHello")
	}
	p += 34

	// Session ID
	if len(b) < p+1 {
		return "", errors.New("truncated session ID")
	}
	sidLen := int(b[p])
	p += 1 + sidLen
	if len(b) < p+2 {
		return "", errors.New("truncated cipher suites")
	}

	// Cipher suites
	csLen := int(binary.BigEndian.Uint16(b[p : p+2]))
	p += 2 + csLen
	if len(b) < p+1 {
		return "", errors.New("truncated compression methods")
	}

	// Compression methods
	compLen := int(b[p])
	p += 1 + compLen
	if len(b) < p+2 {
		return "", errors.New("no TLS extensions present")
	}

	extTotalLen := int(binary.BigEndian.Uint16(b[p : p+2]))
	p += 2
	if len(b) < p+extTotalLen {
		return "", errors.New("truncated TLS extensions")
	}
	end := p + extTotalLen

	var sni string
	foundSNI := false
	for p+4 <= end {
		extType := binary.BigEndian.Uint16(b[p : p+2])
		extLen := int(binary.BigEndian.Uint16(b[p+2 : p+4]))
		p += 4
		if p+extLen > end {
			return "", errors.New("truncated TLS extension payload")
		}
		if extType == 0x0000 { // server_name
			if foundSNI {
				return "", errors.New("duplicate SNI extension")
			}
			ext := b[p : p+extLen]
			if len(ext) < 5 {
				return "", errors.New("truncated SNI extension")
			}
			listLen := int(binary.BigEndian.Uint16(ext[0:2]))
			if listLen != len(ext)-2 {
				return "", errors.New("invalid SNI list length")
			}
			if ext[2] != 0x00 { // host_name
				return "", errors.New("unsupported SNI name type")
			}
			nameLen := int(binary.BigEndian.Uint16(ext[3:5]))
			if nameLen == 0 || 5+nameLen != len(ext) {
				return "", errors.New("invalid SNI hostname length")
			}
			sni = string(ext[5 : 5+nameLen])
			foundSNI = true
		}
		p += extLen
	}
	if !foundSNI {
		return "", errors.New("missing SNI extension")
	}
	return sni, nil
}
