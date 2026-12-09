package v1alpha1

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Validate enforces all schema, networking, and authentication invariants on a Cell.
func (c *Cell) Validate() error {
	var errs []error

	if c.APIVersion != APIVersion {
		errs = append(errs, fmt.Errorf("apiVersion must be %q, got %q", APIVersion, c.APIVersion))
	}
	if c.Kind != KindCell {
		errs = append(errs, fmt.Errorf("kind must be %q, got %q", KindCell, c.Kind))
	}
	if err := validateDNSLabel(c.Metadata.Name); err != nil {
		errs = append(errs, fmt.Errorf("metadata.name: %w", err))
	}

	if c.Spec.Listen != nil && c.Spec.Listen.Address != "" {
		if _, err := netip.ParseAddr(c.Spec.Listen.Address); err != nil {
			errs = append(
				errs,
				fmt.Errorf("spec.listen.address %q: %w", c.Spec.Listen.Address, err),
			)
		}
	}

	if err := validateOverlay(&c.Spec.Overlay); err != nil {
		errs = append(errs, err)
	}
	if err := validateLifecycle(&c.Spec.Lifecycle); err != nil {
		errs = append(errs, err)
	}
	if c.Spec.Isolation != "" && c.Spec.Isolation != "default" {
		errs = append(
			errs,
			fmt.Errorf(
				"spec.isolation %q is not supported in MVP (only \"default\")",
				c.Spec.Isolation,
			),
		)
	}

	if c.Spec.Sources != nil {
		if err := validateSourcePolicy("spec.sources", c.Spec.Sources); err != nil {
			errs = append(errs, err)
		}
	}

	usedTCPPorts := make(map[int]string)
	usedUDPPorts := make(map[int]string)
	if c.Spec.Health != nil {
		if err := validateEndpoint("spec.health", c.Spec.Health, usedTCPPorts); err != nil {
			errs = append(errs, err)
		}
	}
	if c.Spec.Metrics != nil {
		if err := validateEndpoint("spec.metrics", c.Spec.Metrics, usedTCPPorts); err != nil {
			errs = append(errs, err)
		}
	}
	if c.Spec.Telemetry != nil {
		if err := validateTelemetry("spec.telemetry", c.Spec.Telemetry); err != nil {
			errs = append(errs, err)
		}
	}

	if len(c.Spec.Routes) == 0 {
		errs = append(errs, errors.New("spec.routes must contain at least one route"))
	}

	seenNames := make(map[string]struct{}, len(c.Spec.Routes))
	for i := range c.Spec.Routes {
		r := &c.Spec.Routes[i]
		prefix := fmt.Sprintf("spec.routes[%d]", i)
		if r.Name != "" {
			prefix = fmt.Sprintf("spec.routes[%q]", r.Name)
		}
		if err := validateRoute(
			prefix,
			r,
			c.Spec.Sources,
			seenNames,
			usedTCPPorts,
			usedUDPPorts,
		); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

func validateDNSLabel(name string) error {
	if len(name) == 0 || len(name) > 63 {
		return fmt.Errorf("%q must be 1..63 characters", name)
	}
	for i := 0; i < len(name); i++ {
		ch := name[i]
		isLower := ch >= 'a' && ch <= 'z'
		isDigit := ch >= '0' && ch <= '9'
		if !isLower && !isDigit && ch != '-' {
			return fmt.Errorf("%q must be a lowercase DNS-1123 label (a-z, 0-9, '-')", name)
		}
		if (i == 0 || i == len(name)-1) && ch == '-' {
			return fmt.Errorf("%q must start and end with an alphanumeric character", name)
		}
	}
	return nil
}

func validateOverlay(o *OverlaySpec) error {
	var errs []error
	switch o.Driver {
	case "tailscale", "wireguard", "netbird":
	case "":
		errs = append(errs, errors.New("spec.overlay.driver is required"))
	default:
		errs = append(errs, fmt.Errorf("spec.overlay.driver %q is unsupported", o.Driver))
	}
	if o.CredentialsRef == nil || strings.TrimSpace(o.CredentialsRef.Name) == "" {
		errs = append(errs, errors.New("spec.overlay.credentialsRef.name is required"))
	}
	return errors.Join(errs...)
}

func validateLifecycle(l *LifecycleSpec) error {
	var errs []error
	switch l.EffectiveMode() {
	case LifecyclePersistent:
		if l.TTL.Duration != 0 {
			errs = append(
				errs,
				errors.New("spec.lifecycle.ttl is only valid when mode is ephemeral"),
			)
		}
	case LifecycleEphemeral:
		if l.TTL.Duration < 0 {
			errs = append(errs, errors.New("spec.lifecycle.ttl must be positive"))
		}
	default:
		errs = append(errs, fmt.Errorf("spec.lifecycle.mode %q is invalid", l.Mode))
	}
	return errors.Join(errs...)
}

func validateSourcePolicy(path string, sp *SourcePolicy) error {
	var errs []error
	for _, cidr := range sp.CIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			errs = append(errs, fmt.Errorf("%s.cidrs: invalid CIDR %q: %w", path, cidr, err))
		}
	}
	if sp.ProxyProtocol != nil {
		if sp.ProxyProtocol.Version != "" && sp.ProxyProtocol.Version != "v2" {
			errs = append(
				errs,
				fmt.Errorf(
					"%s.proxyProtocol.version %q is unsupported (only \"v2\")",
					path,
					sp.ProxyProtocol.Version,
				),
			)
		}
		if len(sp.ProxyProtocol.TrustedProxies) == 0 {
			errs = append(
				errs,
				fmt.Errorf("%s.proxyProtocol.trustedProxies must be non-empty", path),
			)
		}
		for _, cidr := range sp.ProxyProtocol.TrustedProxies {
			if _, err := netip.ParsePrefix(cidr); err != nil {
				errs = append(
					errs,
					fmt.Errorf(
						"%s.proxyProtocol.trustedProxies: invalid CIDR %q: %w",
						path,
						cidr,
						err,
					),
				)
			}
		}
	}
	return errors.Join(errs...)
}

func validateTelemetry(path string, t *TelemetrySpec) error {
	var errs []error
	if t.SampleRate != nil && (*t.SampleRate < 0.0 || *t.SampleRate > 1.0) {
		errs = append(errs, fmt.Errorf("%s.sampleRate must be between 0.0 and 1.0", path))
	}
	if t.OTLP != nil {
		if strings.TrimSpace(t.OTLP.Endpoint) == "" {
			errs = append(errs, fmt.Errorf("%s.otlp.endpoint is required", path))
		}
		switch t.OTLP.Protocol {
		case "", "grpc", "http":
		default:
			errs = append(
				errs,
				fmt.Errorf(
					"%s.otlp.protocol %q must be \"grpc\" or \"http\"",
					path,
					t.OTLP.Protocol,
				),
			)
		}
		if t.OTLP.CARef != nil && strings.TrimSpace(t.OTLP.CARef.Name) == "" {
			errs = append(errs, fmt.Errorf("%s.otlp.caRef.name is required", path))
		}
		if t.OTLP.HeadersRef != nil && strings.TrimSpace(t.OTLP.HeadersRef.Name) == "" {
			errs = append(errs, fmt.Errorf("%s.otlp.headersRef.name is required", path))
		}
	}
	return errors.Join(errs...)
}

func validateEndpoint(path string, ep *EndpointConfig, usedPorts map[int]string) error {
	var errs []error
	if ep.Address != "" {
		if _, err := netip.ParseAddr(ep.Address); err != nil {
			errs = append(errs, fmt.Errorf("%s.address %q: %w", path, ep.Address, err))
		}
	}
	if ep.Port < 1 || ep.Port > 65535 {
		errs = append(
			errs,
			fmt.Errorf("%s.port must be between 1 and 65535, got %d", path, ep.Port),
		)
	} else if owner, exists := usedPorts[ep.Port]; exists {
		errs = append(errs, fmt.Errorf("%s.port %d conflicts with %s", path, ep.Port, owner))
	} else {
		usedPorts[ep.Port] = path
	}
	if ep.Sources == nil || len(ep.Sources.CIDRs) == 0 {
		errs = append(errs, fmt.Errorf("%s.sources.cidrs must be non-empty", path))
	} else if err := validateSourcePolicy(path+".sources", ep.Sources); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func validateRoute(
	path string,
	r *RouteSpec,
	cellSources *SourcePolicy,
	seenNames map[string]struct{},
	usedTCPPorts map[int]string,
	usedUDPPorts map[int]string,
) error {
	var errs []error

	if strings.TrimSpace(r.Name) == "" {
		errs = append(errs, fmt.Errorf("%s.name is required", path))
	} else if _, dup := seenNames[r.Name]; dup {
		errs = append(errs, fmt.Errorf("%s: duplicate route name %q", path, r.Name))
	} else {
		seenNames[r.Name] = struct{}{}
	}

	if r.Listen.Address != "" {
		if _, err := netip.ParseAddr(r.Listen.Address); err != nil {
			errs = append(errs, fmt.Errorf("%s.listen.address %q: %w", path, r.Listen.Address, err))
		}
	}
	if r.Listen.Port < 1 || r.Listen.Port > 65535 {
		errs = append(
			errs,
			fmt.Errorf("%s.listen.port must be between 1 and 65535, got %d", path, r.Listen.Port),
		)
	} else {
		usesTCP := r.Listen.Protocol != ProtocolUDP
		usesUDP := r.Listen.Protocol == ProtocolUDP ||
			(r.Listen.Protocol == ProtocolHTTPS && r.Listen.HTTP3)
		if usesTCP {
			if owner, exists := usedTCPPorts[r.Listen.Port]; exists {
				errs = append(
					errs,
					fmt.Errorf("%s.listen.port %d conflicts with %s", path, r.Listen.Port, owner),
				)
			} else {
				usedTCPPorts[r.Listen.Port] = path
			}
		}
		if usesUDP {
			if owner, exists := usedUDPPorts[r.Listen.Port]; exists {
				errs = append(
					errs,
					fmt.Errorf(
						"%s.listen.port %d (udp) conflicts with %s",
						path,
						r.Listen.Port,
						owner,
					),
				)
			} else {
				usedUDPPorts[r.Listen.Port] = path
			}
		}
	}

	if r.Listen.HTTP3 && r.Listen.Protocol != ProtocolHTTPS {
		errs = append(errs, fmt.Errorf("%s.listen.http3 is only valid on https routes", path))
	}

	switch r.Listen.Protocol {
	case ProtocolTCP:
		if r.Listen.TLS != nil {
			errs = append(errs, fmt.Errorf("%s.listen.tls is not allowed for tcp routes", path))
		}
	case ProtocolUDP:
		if r.Listen.TLS != nil {
			errs = append(errs, fmt.Errorf("%s.listen.tls is not allowed for udp routes", path))
		}
		if r.Sources != nil && r.Sources.ProxyProtocol != nil {
			errs = append(
				errs,
				fmt.Errorf("%s.sources.proxyProtocol is not supported for udp routes", path),
			)
		}
	case ProtocolTLSPassthrough:
		if r.Listen.TLS != nil {
			errs = append(
				errs,
				fmt.Errorf("%s.listen.tls is not allowed for tls-passthrough routes", path),
			)
		}
		if len(r.Listen.SNI) == 0 {
			errs = append(
				errs,
				fmt.Errorf("%s.listen.sni must be non-empty for tls-passthrough routes", path),
			)
		}
	case ProtocolHTTP:
		if r.Listen.TLS != nil {
			errs = append(errs, fmt.Errorf("%s.listen.tls is not allowed for http routes", path))
		}
	case ProtocolHTTPS:
		if err := validateListenerTLS(path+".listen.tls", r.Listen.TLS); err != nil {
			errs = append(errs, err)
		}
	case ProtocolGRPC:
		if r.Listen.TLS != nil {
			if err := validateListenerTLS(path+".listen.tls", r.Listen.TLS); err != nil {
				errs = append(errs, err)
			}
		}
	default:
		errs = append(errs, fmt.Errorf("%s.listen.protocol %q is invalid", path, r.Listen.Protocol))
	}

	if strings.TrimSpace(r.Upstream.Host) == "" {
		errs = append(errs, fmt.Errorf("%s.upstream.host is required", path))
	}
	if r.Upstream.Port < 1 || r.Upstream.Port > 65535 {
		errs = append(
			errs,
			fmt.Errorf(
				"%s.upstream.port must be between 1 and 65535, got %d",
				path,
				r.Upstream.Port,
			),
		)
	}
	isL7 := r.Listen.Protocol == ProtocolHTTP ||
		r.Listen.Protocol == ProtocolHTTPS ||
		r.Listen.Protocol == ProtocolGRPC

	if r.Upstream.TLS != nil {
		if !isL7 {
			errs = append(
				errs,
				fmt.Errorf("%s.upstream.tls is only valid on http, https, or grpc routes", path),
			)
		}
		switch r.Upstream.TLS.Mode {
		case "", "none", "reoriginate":
		default:
			errs = append(
				errs,
				fmt.Errorf("%s.upstream.tls.mode %q is invalid", path, r.Upstream.TLS.Mode),
			)
		}
		if r.Upstream.TLS.CARef != nil && strings.TrimSpace(r.Upstream.TLS.CARef.Name) == "" {
			errs = append(errs, fmt.Errorf("%s.upstream.tls.caRef.name is required", path))
		}
	}
	if r.Upstream.HostHeader != "" {
		if !isL7 {
			errs = append(
				errs,
				fmt.Errorf(
					"%s.upstream.hostHeader is only valid on http, https, or grpc routes",
					path,
				),
			)
		}
		if r.Upstream.HostHeader != "upstream" && r.Upstream.HostHeader != "consumer" {
			errs = append(
				errs,
				fmt.Errorf(
					"%s.upstream.hostHeader %q must be \"upstream\" or \"consumer\"",
					path,
					r.Upstream.HostHeader,
				),
			)
		}
	}

	if r.Limits != nil {
		if r.Limits.MaxConns < 0 {
			errs = append(errs, fmt.Errorf("%s.limits.maxConns must be non-negative", path))
		}
		if r.Limits.DialTimeout.Duration < 0 {
			errs = append(errs, fmt.Errorf("%s.limits.dialTimeout must be non-negative", path))
		}
		if r.Limits.IdleTimeout.Duration < 0 {
			errs = append(errs, fmt.Errorf("%s.limits.idleTimeout must be non-negative", path))
		}
		if r.Limits.ResponseHeaderTimeout.Duration < 0 {
			errs = append(
				errs,
				fmt.Errorf("%s.limits.responseHeaderTimeout must be non-negative", path),
			)
		}
		if r.Limits.MaxHeaderBytes < 0 {
			errs = append(errs, fmt.Errorf("%s.limits.maxHeaderBytes must be non-negative", path))
		}
	}

	if r.Sources != nil {
		if err := validateSourcePolicy(path+".sources", r.Sources); err != nil {
			errs = append(errs, err)
		}
	}
	effSources := r.EffectiveSources(cellSources)
	if effSources == nil || len(effSources.CIDRs) == 0 {
		errs = append(
			errs,
			fmt.Errorf("%s: effective source CIDR list must be non-empty", path),
		)
	} else if effSources.ProxyProtocol != nil {
		if r.Listen.Protocol == ProtocolUDP {
			errs = append(
				errs,
				fmt.Errorf("%s: proxyProtocol is not supported on udp routes", path),
			)
		}
		if r.Listen.Protocol == ProtocolHTTPS && r.Listen.HTTP3 {
			errs = append(
				errs,
				fmt.Errorf("%s: proxyProtocol is not supported when listen.http3 is enabled", path),
			)
		}
	}

	if err := validateRouteAuth(path+".auth", r); err != nil {
		errs = append(errs, err)
	}

	return errors.Join(errs...)
}

func validateListenerTLS(path string, tls *ListenerTLSConfig) error {
	if tls == nil {
		return fmt.Errorf("%s is required", path)
	}
	var errs []error
	if strings.TrimSpace(tls.CertRef.Name) == "" {
		errs = append(errs, fmt.Errorf("%s.certRef.name is required", path))
	}
	if strings.TrimSpace(tls.KeyRef.Name) == "" {
		errs = append(errs, fmt.Errorf("%s.keyRef.name is required", path))
	}
	return errors.Join(errs...)
}

func validateMTLSConfig(path string, m *MTLSAuthConfig) error {
	if m == nil {
		return fmt.Errorf("%s is required", path)
	}
	var errs []error
	if strings.TrimSpace(m.CARef.Name) == "" {
		errs = append(errs, fmt.Errorf("%s.caRef.name is required", path))
	}
	hasSANs := m.AllowedSANs != nil && (len(m.AllowedSANs.DNS) > 0 || len(m.AllowedSANs.URI) > 0)
	if !hasSANs && !m.AnyFromCA {
		errs = append(
			errs,
			fmt.Errorf(
				"%s: at least one allowedSANs entry is required unless anyFromCA is true",
				path,
			),
		)
	}
	return errors.Join(errs...)
}

func validateRouteAuth(path string, r *RouteSpec) error {
	var errs []error
	in := &r.Auth.Inbound
	isL7 := r.Listen.Protocol == ProtocolHTTP ||
		r.Listen.Protocol == ProtocolHTTPS ||
		r.Listen.Protocol == ProtocolGRPC

	switch in.Mode {
	case "":
		errs = append(errs, fmt.Errorf("%s.inbound.mode must be stated explicitly", path))
	case InboundAuthNone:
		// Allowed on any route unless upstream injects credentials without AllowUnauthenticated.
	case InboundAuthToken:
		if !isL7 {
			errs = append(
				errs,
				fmt.Errorf(
					"%s.inbound.mode \"token\" is only valid on http, https, or grpc routes",
					path,
				),
			)
		}
		if !r.Listen.HasTLS() {
			errs = append(
				errs,
				fmt.Errorf("%s.inbound.mode \"token\" requires a TLS listener", path),
			)
		}
		if in.Token == nil || len(in.Token.Tokens) == 0 {
			errs = append(errs, fmt.Errorf("%s.inbound.token.tokens must be non-empty", path))
		} else {
			for i, tok := range in.Token.Tokens {
				if strings.TrimSpace(tok.Name) == "" ||
					strings.TrimSpace(tok.SecretRef.Name) == "" {
					errs = append(
						errs,
						fmt.Errorf(
							"%s.inbound.token.tokens[%d] requires name and secretRef.name",
							path,
							i,
						),
					)
				}
			}
		}
	case InboundAuthTrustedHeader:
		if !isL7 {
			errs = append(
				errs,
				fmt.Errorf(
					"%s.inbound.mode \"trustedHeader\" is only valid on http, https, or grpc routes",
					path,
				),
			)
		}
		if in.TrustedHeader == nil {
			errs = append(errs, fmt.Errorf("%s.inbound.trustedHeader is required", path))
		} else {
			if strings.TrimSpace(in.TrustedHeader.UserHeader) == "" {
				errs = append(
					errs,
					fmt.Errorf("%s.inbound.trustedHeader.userHeader is required", path),
				)
			}
			if in.TrustedHeader.From == nil ||
				(in.TrustedHeader.From.MTLS == nil && len(in.TrustedHeader.From.CIDRs) == 0) {
				errs = append(
					errs,
					fmt.Errorf("%s.inbound.trustedHeader.from must specify mtls or cidrs", path),
				)
			} else {
				if in.TrustedHeader.From.MTLS != nil {
					if !r.Listen.HasTLS() {
						errs = append(
							errs,
							fmt.Errorf(
								"%s.inbound.trustedHeader.from.mtls requires a TLS listener",
								path,
							),
						)
					}
					if err := validateMTLSConfig(
						path+".inbound.trustedHeader.from.mtls",
						in.TrustedHeader.From.MTLS,
					); err != nil {
						errs = append(errs, err)
					}
				}
				for _, cidr := range in.TrustedHeader.From.CIDRs {
					if _, err := netip.ParsePrefix(cidr); err != nil {
						errs = append(
							errs,
							fmt.Errorf(
								"%s.inbound.trustedHeader.from.cidrs: invalid CIDR %q: %w",
								path,
								cidr,
								err,
							),
						)
					}
				}
			}
		}
	case InboundAuthJWT:
		if !isL7 {
			errs = append(
				errs,
				fmt.Errorf(
					"%s.inbound.mode \"jwt\" is only valid on http, https, or grpc routes",
					path,
				),
			)
		}
		if in.JWT == nil {
			errs = append(errs, fmt.Errorf("%s.inbound.jwt is required", path))
		} else {
			if strings.TrimSpace(in.JWT.Issuer) == "" {
				errs = append(errs, fmt.Errorf("%s.inbound.jwt.issuer is required", path))
			}
			if len(in.JWT.Audiences) == 0 {
				errs = append(errs, fmt.Errorf("%s.inbound.jwt.audiences must be non-empty", path))
			}
			hasURL := strings.TrimSpace(in.JWT.JWKS.URL) != ""
			hasRef := in.JWT.JWKS.SecretRef != nil &&
				strings.TrimSpace(in.JWT.JWKS.SecretRef.Name) != ""
			if hasURL == hasRef {
				errs = append(
					errs,
					fmt.Errorf(
						"%s.inbound.jwt.jwks must specify exactly one of url or secretRef",
						path,
					),
				)
			}
			if hasURL &&
				!strings.HasPrefix(
					strings.ToLower(strings.TrimSpace(in.JWT.JWKS.URL)),
					"https://",
				) {
				errs = append(
					errs,
					fmt.Errorf("%s.inbound.jwt.jwks.url must use https://", path),
				)
			}
		}
	case InboundAuthMTLS:
		if !r.Listen.HasTLS() {
			errs = append(
				errs,
				fmt.Errorf("%s.inbound.mode \"mtls\" requires a TLS listener", path),
			)
		}
		if err := validateMTLSConfig(path+".inbound.mtls", in.MTLS); err != nil {
			errs = append(errs, err)
		}
	default:
		errs = append(errs, fmt.Errorf("%s.inbound.mode %q is invalid", path, in.Mode))
	}

	if r.Auth.Upstream != nil {
		up := r.Auth.Upstream
		switch up.Mode {
		case "", UpstreamAuthPassthrough:
		case UpstreamAuthInjectHeader:
			if !isL7 {
				errs = append(
					errs,
					fmt.Errorf(
						"%s.upstream.mode \"injectHeader\" is only valid on http, https, or grpc routes",
						path,
					),
				)
			}
			if in.Mode == InboundAuthNone && !in.AllowUnauthenticated {
				errs = append(
					errs,
					fmt.Errorf(
						"%s.upstream.mode \"injectHeader\" is rejected when inbound mode is \"none\" without allowUnauthenticated: true",
						path,
					),
				)
			}
			if up.InjectHeader == nil ||
				strings.TrimSpace(up.InjectHeader.Header) == "" ||
				strings.TrimSpace(up.InjectHeader.SecretRef.Name) == "" {
				errs = append(
					errs,
					fmt.Errorf("%s.upstream.injectHeader requires header and secretRef.name", path),
				)
			}
		case UpstreamAuthMTLS:
			if !isL7 || r.Upstream.TLS == nil || r.Upstream.TLS.Mode != "reoriginate" {
				errs = append(
					errs,
					fmt.Errorf(
						"%s.upstream.mode \"mtls\" requires an L7 route with upstream.tls.mode \"reoriginate\"",
						path,
					),
				)
			}
			if in.Mode == InboundAuthNone && !in.AllowUnauthenticated {
				errs = append(
					errs,
					fmt.Errorf(
						"%s.upstream.mode \"mtls\" is rejected when inbound mode is \"none\" without allowUnauthenticated: true",
						path,
					),
				)
			}
			if up.MTLS == nil ||
				strings.TrimSpace(up.MTLS.CertRef.Name) == "" ||
				strings.TrimSpace(up.MTLS.KeyRef.Name) == "" {
				errs = append(
					errs,
					fmt.Errorf("%s.upstream.mtls requires certRef.name and keyRef.name", path),
				)
			}
		default:
			errs = append(errs, fmt.Errorf("%s.upstream.mode %q is invalid", path, up.Mode))
		}
	}

	return errors.Join(errs...)
}
