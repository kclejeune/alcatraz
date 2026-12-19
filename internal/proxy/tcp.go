package proxy

import (
	"context"
	"log/slog"
	"net"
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

// TCPRoute serves a single declared L4 TCP route with on-accept source CIDR / PROXY v2 enforcement.
type TCPRoute struct {
	*streamRoute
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
	return &TCPRoute{newStreamRoute(
		"tcp", cellName, route, bindAddr, sources, dialer, auditor, m, tp, logger,
	)}
}

// Serve accepts connections until ctx is cancelled or Close is called.
func (t *TCPRoute) Serve(ctx context.Context) error {
	return t.serve(ctx, t.handleConn)
}

func (t *TCPRoute) handleConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	start := time.Now()
	proxyIP := proxyIPString(source.ExtractProxyIP(client))

	spanCtx, span := t.startSpan(ctx)
	defer span.End()

	upstream, err := t.dialUpstream(spanCtx)
	if err != nil {
		span.SetStatus(codes.Error, "upstream_dial_failed")
		t.logger.Warn(
			"upstream dial failed",
			"remote", client.RemoteAddr().String(),
			"upstream", t.upstream,
			"error", err,
		)
		t.recordAudit(spanCtx, start, client, proxyIP, 0, 0, "upstream_dial_failed")
		return
	}
	defer upstream.Close()

	bytesIn, bytesOut := splice(ctx, client, upstream, t.limits.idle)
	span.SetAttributes(
		attribute.Int64("alcatraz.bytes_in", bytesIn),
		attribute.Int64("alcatraz.bytes_out", bytesOut),
		attribute.String("alcatraz.close_reason", "closed"),
	)
	t.recordAudit(spanCtx, start, client, proxyIP, bytesIn, bytesOut, "closed")
}
