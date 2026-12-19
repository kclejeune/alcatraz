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
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"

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
	*streamRoute
	allowedSNIs []string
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
	snis := make([]string, 0, len(route.Listen.SNI))
	for _, s := range route.Listen.SNI {
		snis = append(snis, strings.ToLower(strings.TrimSpace(s)))
	}
	return &TLSPassthroughRoute{
		streamRoute: newStreamRoute(
			"tls-passthrough", cellName, route, bindAddr, sources, dialer, auditor, m, tp, logger,
		),
		allowedSNIs: snis,
	}
}

// Serve accepts connections until ctx is cancelled or Close is called.
func (r *TLSPassthroughRoute) Serve(ctx context.Context) error {
	return r.serve(ctx, r.HandleConn)
}

// HandleConn validates the ClientHello SNI of a single accepted connection and splices it to the
// upstream. It is also used directly by SNIMux on shared ports.
func (r *TLSPassthroughRoute) HandleConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	start := time.Now()
	proxyIP := proxyIPString(source.ExtractProxyIP(client))

	spanCtx, span := r.startSpan(ctx)
	defer span.End()

	reject := func(reason string) {
		span.SetStatus(codes.Error, reason)
		r.recordAudit(spanCtx, start, client, proxyIP, 0, 0, reason)
	}

	_ = client.SetReadDeadline(time.Now().Add(sniReadTimeout))
	sni, peeked, err := readClientHelloSNI(client)
	_ = client.SetReadDeadline(time.Time{})
	if err != nil {
		reject("invalid_client_hello")
		return
	}
	span.SetAttributes(attribute.String("tls.sni", sni))
	if !slices.Contains(r.allowedSNIs, strings.ToLower(sni)) {
		r.logger.Warn(
			"rejected tls-passthrough connection: unlisted SNI",
			"sni", sni,
			"remote", client.RemoteAddr().String(),
		)
		reject("sni_rejected")
		return
	}

	upstream, err := r.dialUpstream(spanCtx)
	if err != nil {
		reject("upstream_dial_failed")
		return
	}
	defer upstream.Close()

	// Cancel upstream replay immediately if the route/cell context is cancelled.
	stopCancel := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stopCancel()

	// Replay the peeked ClientHello; the write deadline bounds a stalled upstream.
	_ = upstream.SetWriteDeadline(time.Now().Add(r.limits.dial))
	if _, err := upstream.Write(peeked); err != nil {
		reject("upstream_write_failed")
		return
	}
	_ = upstream.SetWriteDeadline(time.Time{})

	bytesIn, bytesOut := splice(ctx, client, upstream, r.limits.idle)
	bytesIn += int64(len(peeked))
	span.SetAttributes(
		attribute.Int64("alcatraz.bytes_in", bytesIn),
		attribute.Int64("alcatraz.bytes_out", bytesOut),
		attribute.String("alcatraz.close_reason", "closed"),
	)
	r.recordAudit(spanCtx, start, client, proxyIP, bytesIn, bytesOut, "closed")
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
