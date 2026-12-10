package proxy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/audit"
	"github.com/kclejeune/alcatraz/internal/driver"
	"github.com/kclejeune/alcatraz/internal/proxy"
	"github.com/kclejeune/alcatraz/internal/secrets"
	"github.com/kclejeune/alcatraz/internal/telemetry"
)

func TestL7Route_OpenTelemetrySpansAndTraceStripping(t *testing.T) {
	var upstreamSawTraceparent string
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()

	upSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			upstreamSawTraceparent = r.Header.Get("Traceparent")
			_, _ = w.Write([]byte("ok"))
		}),
	}
	go func() { _ = upSrv.Serve(upLn) }()
	defer upSrv.Close()

	sr := tracetest.NewSpanRecorder()
	sdkTP := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	defer func() { _ = sdkTP.Shutdown(context.Background()) }()
	tp := telemetry.NewWithTracerProvider(sdkTP, false)

	var auditBuf bytes.Buffer
	auditor := audit.NewLogger(&auditBuf)

	route := v1alpha1.RouteSpec{
		Name:     "web",
		Listen:   v1alpha1.RouteListenSpec{Port: 0, Protocol: v1alpha1.ProtocolHTTP},
		Upstream: v1alpha1.UpstreamSpec{Host: "100.64.0.20", Port: 80},
		Auth: v1alpha1.RouteAuthSpec{
			Inbound: v1alpha1.InboundAuthSpec{Mode: v1alpha1.InboundAuthNone},
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	drv := &localForwardDriver{targetAddr: upLn.Addr().String()}
	l7, err := proxy.NewL7Route(
		"otel-cell",
		route,
		"127.0.0.1",
		"",
		&v1alpha1.SourcePolicy{CIDRs: []string{"127.0.0.1/32"}},
		driver.NewDialer(drv),
		secrets.NewFileResolver(t.TempDir()),
		auditor,
		nil,
		tp,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := l7.Listen(ctx)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = l7.Serve(ctx) }()

	// Send an inbound W3C traceparent from the trusted consumer.
	const incomingTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr.String()+"/hello", nil)
	req.Header.Set("Traceparent", "00-"+incomingTraceID+"-00f067aa0ba902b7-01")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("http request failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	// Verify traceparent was stripped before forwarding to the untrusted overlay upstream.
	if upstreamSawTraceparent != "" {
		t.Fatalf(
			"expected traceparent to be stripped before upstream, got %q",
			upstreamSawTraceparent,
		)
	}

	// Verify span was recorded under the incoming trace ID.
	spans := sr.Ended()
	if len(spans) != 1 {
		t.Fatalf("expected 1 ended span, got %d", len(spans))
	}
	if spans[0].SpanContext().TraceID().String() != incomingTraceID {
		t.Fatalf(
			"expected traceId %s, got %s",
			incomingTraceID,
			spans[0].SpanContext().TraceID().String(),
		)
	}

	// Verify audit JSON log carries the correlated traceId and spanId.
	var ev audit.Event
	if err := json.Unmarshal([]byte(strings.TrimSpace(auditBuf.String())), &ev); err != nil {
		t.Fatalf("unmarshal audit event: %v", err)
	}
	if ev.TraceID != incomingTraceID || ev.SpanID == "" {
		t.Fatalf(
			"expected correlated traceId/spanId in audit log, got traceId=%q spanId=%q",
			ev.TraceID,
			ev.SpanID,
		)
	}
}
