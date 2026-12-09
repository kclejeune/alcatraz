package auth

import (
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/secrets"
	"github.com/kclejeune/alcatraz/internal/tlsutil"
)

// UpstreamPolicy applies header stripping, credential injection, and optional upstream mTLS.
type UpstreamPolicy struct {
	stripHeaders []string
	injectHeader string
	injectValue  string
	mtlsReloader *tlsutil.CertReloader
}

// NewUpstreamPolicy resolves secrets and constructs an UpstreamPolicy for a route.
func NewUpstreamPolicy(
	spec *v1alpha1.UpstreamAuthSpec,
	resolver secrets.Resolver,
	logger *slog.Logger,
) (*UpstreamPolicy, error) {
	p := &UpstreamPolicy{}
	if spec == nil {
		return p, nil
	}
	p.stripHeaders = append(p.stripHeaders, spec.StripHeaders...)

	switch spec.Mode {
	case "", v1alpha1.UpstreamAuthPassthrough:
	case v1alpha1.UpstreamAuthInjectHeader:
		val, err := resolver.Resolve(spec.InjectHeader.SecretRef)
		if err != nil {
			return nil, fmt.Errorf(
				"resolve injectHeader secret %q: %w",
				spec.InjectHeader.SecretRef.Name,
				err,
			)
		}
		p.injectHeader = spec.InjectHeader.Header
		p.injectValue = spec.InjectHeader.Prefix + string(val)
	case v1alpha1.UpstreamAuthMTLS:
		reloader, err := tlsutil.NewCertReloader(
			resolver,
			spec.MTLS.CertRef,
			spec.MTLS.KeyRef,
			logger,
		)
		if err != nil {
			return nil, fmt.Errorf("load upstream mTLS client cert: %w", err)
		}
		p.mtlsReloader = reloader
	default:
		return nil, fmt.Errorf("unsupported upstream auth mode %q", spec.Mode)
	}
	return p, nil
}

// Apply mutates the outbound request headers and trailers before forwarding to the overlay
// upstream.
func (p *UpstreamPolicy) Apply(req *http.Request, inboundStrip []string) {
	stripMap := func(hdr http.Header) {
		if hdr == nil {
			return
		}
		for name := range hdr {
			if strings.HasPrefix(strings.ToLower(name), "x-alcatraz-") {
				hdr.Del(name)
			}
		}
		for _, h := range inboundStrip {
			hdr.Del(h)
		}
		for _, h := range p.stripHeaders {
			hdr.Del(h)
		}
	}

	stripMap(req.Header)
	stripMap(req.Trailer)

	// Inject upstream credential header (overwriting any client-supplied value).
	if p.injectHeader != "" {
		req.Header.Set(p.injectHeader, p.injectValue)
	}
}

// MTLSReloader returns the upstream client certificate reloader if upstream mTLS is enabled.
func (p *UpstreamPolicy) MTLSReloader() *tlsutil.CertReloader {
	if p == nil {
		return nil
	}
	return p.mtlsReloader
}
