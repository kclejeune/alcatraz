package telemetry

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"strings"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc/credentials"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/secrets"
	"github.com/kclejeune/alcatraz/internal/tlsutil"
)

const instrumentationName = "github.com/kclejeune/alcatraz"

// Provider wraps an OpenTelemetry TracerProvider (or a no-op provider when disabled).
type Provider struct {
	tp                  trace.TracerProvider
	shutdown            func(context.Context) error
	propagator          propagation.TextMapPropagator
	propagateToUpstream bool
}

// NewNoop returns a zero-overhead disabled telemetry Provider.
func NewNoop() *Provider {
	return &Provider{
		tp:         noop.NewTracerProvider(),
		shutdown:   func(context.Context) error { return nil },
		propagator: propagation.TraceContext{},
	}
}

// NewWithTracerProvider wraps a custom trace.TracerProvider (useful for tests).
func NewWithTracerProvider(tp trace.TracerProvider, propagateToUpstream bool) *Provider {
	return &Provider{
		tp:                  tp,
		shutdown:            func(context.Context) error { return nil },
		propagator:          propagation.TraceContext{},
		propagateToUpstream: propagateToUpstream,
	}
}

// New initializes an OpenTelemetry OTLP trace Provider from CellSpec.Telemetry.
// When spec.Telemetry or spec.Telemetry.OTLP is nil, it returns a no-op Provider.
func New(
	ctx context.Context,
	cfg *v1alpha1.Cell,
	resolver secrets.Resolver,
) (*Provider, error) {
	if cfg == nil || cfg.Spec.Telemetry == nil || cfg.Spec.Telemetry.OTLP == nil {
		return NewNoop(), nil
	}

	tSpec := cfg.Spec.Telemetry
	otlp := tSpec.OTLP

	var headers map[string]string
	if otlp.HeadersRef != nil {
		raw, err := resolver.Resolve(*otlp.HeadersRef)
		if err != nil {
			return nil, fmt.Errorf("resolve telemetry headers %q: %w", otlp.HeadersRef.Name, err)
		}
		if err := json.Unmarshal(raw, &headers); err != nil {
			return nil, fmt.Errorf("parse telemetry headers JSON %q: %w", otlp.HeadersRef.Name, err)
		}
	}

	var tlsCfg *tls.Config
	if !otlp.Insecure && otlp.CARef != nil {
		pool, err := tlsutil.LoadCAPool(resolver, otlp.CARef)
		if err != nil {
			return nil, fmt.Errorf("load telemetry CA: %w", err)
		}
		tlsCfg = &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
		}
	}

	var (
		exp sdktrace.SpanExporter
		err error
	)
	proto := strings.ToLower(strings.TrimSpace(otlp.Protocol))
	switch proto {
	case "", "grpc":
		opts := []otlptracegrpc.Option{
			otlptracegrpc.WithEndpoint(otlp.Endpoint),
		}
		if otlp.Insecure {
			opts = append(opts, otlptracegrpc.WithInsecure())
		} else if tlsCfg != nil {
			opts = append(opts, otlptracegrpc.WithTLSCredentials(credentials.NewTLS(tlsCfg)))
		}
		if len(headers) > 0 {
			opts = append(opts, otlptracegrpc.WithHeaders(headers))
		}
		exp, err = otlptracegrpc.New(ctx, opts...)
	case "http":
		opts := []otlptracehttp.Option{
			otlptracehttp.WithEndpoint(otlp.Endpoint),
		}
		if otlp.Insecure {
			opts = append(opts, otlptracehttp.WithInsecure())
		} else if tlsCfg != nil {
			opts = append(opts, otlptracehttp.WithTLSClientConfig(tlsCfg))
		}
		if len(headers) > 0 {
			opts = append(opts, otlptracehttp.WithHeaders(headers))
		}
		exp, err = otlptracehttp.New(ctx, opts...)
	default:
		return nil, fmt.Errorf("unsupported OTLP protocol %q", otlp.Protocol)
	}
	if err != nil {
		return nil, fmt.Errorf("create OTLP trace exporter: %w", err)
	}

	res, err := resource.New(
		ctx,
		resource.WithAttributes(
			semconv.ServiceName("alcatraz-cell"),
			attribute.String("alcatraz.cell", cfg.Metadata.Name),
			attribute.String("alcatraz.driver", cfg.Spec.Overlay.Driver),
		),
	)
	if err != nil {
		_ = exp.Shutdown(ctx)
		return nil, fmt.Errorf("create OTel resource: %w", err)
	}

	sampler := sdktrace.ParentBased(sdktrace.TraceIDRatioBased(tSpec.EffectiveSampleRate()))
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sampler),
	)

	return &Provider{
		tp:                  tp,
		shutdown:            tp.Shutdown,
		propagator:          propagation.TraceContext{},
		propagateToUpstream: tSpec.PropagateToUpstream,
	}, nil
}

// Tracer returns the Alcatraz instrumentation tracer.
func (p *Provider) Tracer() trace.Tracer {
	if p == nil || p.tp == nil {
		return noop.NewTracerProvider().Tracer(instrumentationName)
	}
	return p.tp.Tracer(instrumentationName)
}

// Propagator returns the W3C TraceContext propagator.
func (p *Provider) Propagator() propagation.TextMapPropagator {
	if p == nil || p.propagator == nil {
		return propagation.TraceContext{}
	}
	return p.propagator
}

// PropagateToUpstream reports whether traceparent/tracestate should be forwarded to overlay
// upstreams.
func (p *Provider) PropagateToUpstream() bool {
	return p != nil && p.propagateToUpstream
}

// Shutdown flushes and closes the underlying TracerProvider.
func (p *Provider) Shutdown(ctx context.Context) error {
	if p == nil || p.shutdown == nil {
		return nil
	}
	return p.shutdown(ctx)
}

// TraceIDs extracts the hex trace and span IDs from ctx if a valid span is active.
func TraceIDs(ctx context.Context) (traceID, spanID string) {
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return "", ""
	}
	return sc.TraceID().String(), sc.SpanID().String()
}
