package v1alpha1

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/kclejeune/alcatraz/api/overlay/netbird"
	"github.com/kclejeune/alcatraz/api/overlay/tailscale"
	"github.com/kclejeune/alcatraz/api/overlay/wireguard"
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

	switch c.Spec.EffectiveRole() {
	case CellRoleDialer, CellRoleOverlayListener:
	default:
		errs = append(errs, fmt.Errorf("spec.role %q is invalid", c.Spec.Role))
	}

	if c.Spec.Listen != nil && c.Spec.Listen.Address != "" {
		if _, err := netip.ParseAddr(c.Spec.Listen.Address); err != nil {
			errs = append(
				errs,
				fmt.Errorf("spec.listen.address %q: %w", c.Spec.Listen.Address, err),
			)
		}
	}

	if c.Spec.Role == CellRoleOverlayListener && c.Spec.Overlay.Driver == "wireguard" {
		errs = append(errs, errors.New("wireguard does not support overlay-listener"))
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
	if c.Spec.UI != nil {
		if err := validateUI("spec.ui", c.Spec.UI, c.Spec.OIDCClients, usedTCPPorts); err != nil {
			errs = append(errs, err)
		}
	}
	if len(c.Spec.OIDCClients) > 0 {
		if err := validateOIDCClients("spec.oidcClients", c.Spec.OIDCClients); err != nil {
			errs = append(errs, err)
		}
	}
	if c.Spec.Telemetry != nil {
		if err := validateTelemetry("spec.telemetry", c.Spec.Telemetry); err != nil {
			errs = append(errs, err)
		}
	}
	if c.Spec.Exposure != nil {
		if err := validateExposure("spec.exposure", c.Spec.Exposure); err != nil {
			errs = append(errs, err)
		}
	}
	if c.Spec.Resources != nil {
		if err := validateResources("spec.resources", c.Spec.Resources); err != nil {
			errs = append(errs, err)
		}
	}

	if len(c.Spec.Routes) == 0 {
		errs = append(errs, errors.New("spec.routes must contain at least one route"))
	}

	seenNames := make(map[string]struct{}, len(c.Spec.Routes))
	// A wildcard overlaps every address. Overlay listeners also bind by port
	// alone. Keep the administrative endpoints reserved on all addresses.
	type bindings struct {
		tcp, udp map[int]string
		shared   map[int]*sharedPortState
	}
	byAddress := map[string]*bindings{}
	for i, p := range c.PlanRoutes() {
		route := c.Spec.Routes[i]
		route.Listen.Address = p.Route.Listen.Address
		address := route.Listen.Address
		if ip, err := netip.ParseAddr(address); err == nil {
			address = ip.Unmap().String()
			if ip.Unmap().IsUnspecified() {
				address = ""
			}
		}
		if c.Spec.EffectiveRole() == CellRoleOverlayListener {
			address = ""
		}
		bound := byAddress[address]
		if bound == nil {
			bound = &bindings{
				maps.Clone(usedTCPPorts),
				maps.Clone(usedUDPPorts),
				make(map[int]*sharedPortState),
			}
			byAddress[address] = bound
		}
		for other, b := range byAddress {
			if other == address || (other != "" && address != "") {
				continue
			}
			for _, transport := range p.Transports {
				ports, reserved := b.tcp, usedTCPPorts
				if transport == "UDP" {
					ports, reserved = b.udp, usedUDPPorts
				}
				// Administrative ports are already checked in the current bucket.
				if _, ok := reserved[route.Listen.Port]; ok {
					continue
				}
				if owner, ok := ports[route.Listen.Port]; ok {
					errs = append(
						errs,
						fmt.Errorf(
							"spec.routes[%q].listen.port %d conflicts with %s",
							route.Name,
							route.Listen.Port,
							owner,
						),
					)
				}
			}
		}
		r := &route
		prefix := fmt.Sprintf("spec.routes[%d]", i)
		if r.Name != "" {
			prefix = fmt.Sprintf("spec.routes[%q]", r.Name)
		}
		if err := validateRoute(
			prefix,
			r,
			c.Spec.EffectiveRole(),
			c.Spec.Sources,
			c.Spec.Exposure,
			c.Spec.OIDCClients,
			seenNames,
			bound.tcp, bound.udp, bound.shared,
		); err != nil {
			errs = append(errs, err)
		}
	}

	for _, g := range c.ListenerGroups() {
		if len(g.Entries) > 1 {
			if err := c.Spec.validateCallbacks(g); err != nil {
				errs = append(errs, err)
			}
		}
	}
	// Prevent HTTP Basic credentials cached by browsers for an origin (RFC 7617 §2.2) from being
	// sent to an unauthenticated sibling route sharing the same listener and hostname.
	cellAddr := ""
	if c.Spec.Listen != nil {
		cellAddr = c.Spec.Listen.Address
	}
	for i := range c.Spec.Routes {
		ri := c.Spec.Routes[i]
		if ri.Auth.Inbound.Mode != InboundAuthBasic {
			continue
		}
		for j := range c.Spec.Routes {
			if i == j {
				continue
			}
			rj := c.Spec.Routes[j]
			if rj.Auth.Inbound.Mode != "" && rj.Auth.Inbound.Mode != InboundAuthNone {
				continue
			}
			if ri.Listen.Port == rj.Listen.Port &&
				ri.EffectiveAddress(cellAddr) == rj.EffectiveAddress(cellAddr) &&
				hostsOverlap(ri.Listen.Hosts, rj.Listen.Hosts) {
				errs = append(
					errs,
					fmt.Errorf(
						"spec.routes[%q]: inbound basic auth cannot share host/port with unauthenticated route %q (prevents browser Basic credential leakage)",
						ri.Name,
						rj.Name,
					),
				)
			}
		}
	}

	return errors.Join(errs...)
}

func hostsOverlap(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return true
	}
	for _, ha := range a {
		na := canonicalShareHost(ha)
		for _, hb := range b {
			if na == canonicalShareHost(hb) {
				return true
			}
		}
	}
	return false
}

func hasControlOrSpace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validateNonBlankList(field string, items []string) error {
	for i, item := range items {
		if strings.TrimSpace(item) == "" {
			return fmt.Errorf("%s[%d] must not be blank", field, i)
		}
	}
	return nil
}

// blankEntryErrs reports "<field> contains empty entry" once per blank item.
func blankEntryErrs(field string, items []string) []error {
	var errs []error
	for _, item := range items {
		if strings.TrimSpace(item) == "" {
			errs = append(errs, fmt.Errorf("%s contains empty entry", field))
		}
	}
	return errs
}

// cidrErrs reports each entry of cidrs that does not parse as a CIDR prefix.
func cidrErrs(field string, cidrs []string) []error {
	var errs []error
	for _, cidr := range cidrs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			errs = append(errs, fmt.Errorf("%s: invalid CIDR %q: %w", field, cidr, err))
		}
	}
	return errs
}

func isHTTPSURL(s string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), "https://")
}

func validTLSMinVersion(v string) bool {
	return v == "" || v == "1.2" || v == "1.3"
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
	case "tailscale":
		errs = append(errs, tailscale.Validate(o.Tailscale))
	case "wireguard":
		errs = append(errs, wireguard.Validate(o.WireGuard))
	case "netbird":
		errs = append(errs, netbird.Validate(o.NetBird))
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
	errs = append(errs, cidrErrs(path+".cidrs", sp.CIDRs)...)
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
		errs = append(
			errs,
			cidrErrs(path+".proxyProtocol.trustedProxies", sp.ProxyProtocol.TrustedProxies)...,
		)
	}
	if sp.CrowdSec != nil && sp.CrowdSec.Enabled {
		u, err := url.Parse(strings.TrimSpace(sp.CrowdSec.LAPIURL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			errs = append(
				errs,
				fmt.Errorf(
					"%s.crowdsec.lapiURL %q must be a valid http:// or https:// URL",
					path,
					sp.CrowdSec.LAPIURL,
				),
			)
		}
		if strings.TrimSpace(sp.CrowdSec.APIKeyRef.Name) == "" {
			errs = append(
				errs,
				fmt.Errorf("%s.crowdsec.apiKeyRef.name is required", path),
			)
		}
		if sp.CrowdSec.PollInterval.Duration < 0 {
			errs = append(
				errs,
				fmt.Errorf("%s.crowdsec.pollInterval must be non-negative", path),
			)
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
		} else if t.OTLP.Insecure && !IsLoopbackEndpoint(t.OTLP.Endpoint) {
			errs = append(
				errs,
				fmt.Errorf(
					"%s.otlp.insecure is only permitted for loopback endpoints (require TLS for off-host OTLP collectors)",
					path,
				),
			)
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

func validateExposure(path string, exp *ExposureSpec) error {
	var errs []error
	switch exp.ServiceType {
	case "", "ClusterIP", "NodePort", "LoadBalancer":
	default:
		errs = append(
			errs,
			fmt.Errorf(
				"%s.serviceType %q must be \"ClusterIP\", \"NodePort\", or \"LoadBalancer\"",
				path,
				exp.ServiceType,
			),
		)
	}
	switch exp.ExternalTrafficPolicy {
	case "", "Local", "Cluster":
	default:
		errs = append(
			errs,
			fmt.Errorf(
				"%s.externalTrafficPolicy %q must be \"Local\" or \"Cluster\"",
				path,
				exp.ExternalTrafficPolicy,
			),
		)
	}
	return errors.Join(errs...)
}

func validateResources(path string, res *CellResources) error {
	var errs []error
	parse := func(field, raw, fallback string) resource.Quantity {
		if raw == "" {
			return resource.MustParse(fallback)
		}
		q, err := resource.ParseQuantity(raw)
		if err != nil || q.Sign() <= 0 {
			errs = append(
				errs,
				fmt.Errorf(
					"%s %q is not a valid positive Kubernetes resource quantity",
					field,
					raw,
				),
			)
			return resource.MustParse(fallback)
		}
		return q
	}
	requests, limits := ResourceQuantities{}, ResourceQuantities{}
	if res.Requests != nil {
		requests = *res.Requests
	}
	if res.Limits != nil {
		limits = *res.Limits
	}
	for _, item := range []struct{ name, request, limit, defaultRequest, defaultLimit string }{
		{"cpu", requests.CPU, limits.CPU, "50m", "500m"},
		{"memory", requests.Memory, limits.Memory, "64Mi", "256Mi"},
		{"ephemeralStorage", requests.EphemeralStorage, limits.EphemeralStorage, "64Mi", "256Mi"},
	} {
		req := parse(path+".requests."+item.name, item.request, item.defaultRequest)
		lim := parse(path+".limits."+item.name, item.limit, item.defaultLimit)
		if req.Cmp(lim) > 0 {
			errs = append(
				errs,
				fmt.Errorf(
					"%s.requests.%s must not exceed %s.limits.%s",
					path,
					item.name,
					path,
					item.name,
				),
			)
		}
	}
	parse(path+".stateSizeLimit", res.StateSizeLimit, "128Mi")
	return errors.Join(errs...)
}

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// IsPublicPrefix reports whether pfx reaches any address outside private, loopback, CGNAT,
// link-local, or ULA ranges.
func IsPublicPrefix(pfx netip.Prefix) bool {
	pfx = pfx.Masked()
	if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
		pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
	}
	for _, priv := range nonPublicPrefixes {
		if priv.Addr().Is4() == pfx.Addr().Is4() &&
			pfx.Bits() >= priv.Bits() &&
			priv.Contains(pfx.Addr()) {
			return false
		}
	}
	return true
}

// IsPublicExposure reports whether a listener with sources and optional Kubernetes exposure can
// receive traffic from non-private/public addresses.
func IsPublicExposure(sources *SourcePolicy, exposure *ExposureSpec) bool {
	if exposure != nil &&
		(exposure.ServiceType == "LoadBalancer" || exposure.ServiceType == "NodePort") {
		return true
	}
	if sources == nil {
		return false
	}
	for _, raw := range sources.CIDRs {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		if IsPublicPrefix(pfx) {
			return true
		}
	}
	return false
}

// IsLoopbackEndpoint reports whether an endpoint string (host, host:port, or URL) targets only a
// loopback address (localhost, 127.0.0.0/8, or ::1).
func IsLoopbackEndpoint(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	host := s
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return false
		}
		host = u.Hostname()
	} else if h, _, err := net.SplitHostPort(s); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

func validateEndpoint(path string, ep *EndpointConfig, usedPorts map[int]string) error {
	return errors.Join(validateBindEndpoint(path, ep.Address, ep.Port, ep.Sources, usedPorts)...)
}

// validateBindEndpoint checks a standalone listener's address, port (claiming it in usedPorts),
// and required source policy.
func validateBindEndpoint(
	path, address string,
	port int,
	sources *SourcePolicy,
	usedPorts map[int]string,
) []error {
	var errs []error
	if address != "" {
		if _, err := netip.ParseAddr(address); err != nil {
			errs = append(errs, fmt.Errorf("%s.address %q: %w", path, address, err))
		}
	}
	if port < 1 || port > 65535 {
		errs = append(errs, fmt.Errorf("%s.port must be between 1 and 65535, got %d", path, port))
	} else if owner, exists := usedPorts[port]; exists {
		errs = append(errs, fmt.Errorf("%s.port %d conflicts with %s", path, port, owner))
	} else {
		usedPorts[port] = path
	}
	if sources == nil || len(sources.CIDRs) == 0 {
		errs = append(errs, fmt.Errorf("%s.sources.cidrs must be non-empty", path))
	} else if err := validateSourcePolicy(path+".sources", sources); err != nil {
		errs = append(errs, err)
	}
	return errs
}

type sharedPortState struct {
	protocol Protocol
	address  string
	http3    bool
	owner    string
	keys     map[string]string // lowercased host or SNI -> route path
}

func validateOIDCClients(path string, clients map[string]OIDCClientConfig) error {
	var errs []error
	names := make([]string, 0, len(clients))
	for name := range clients {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		c := clients[name]
		p := fmt.Sprintf("%s[%q]", path, name)
		if strings.TrimSpace(name) == "" || !isValidRouteName(name) {
			errs = append(
				errs,
				fmt.Errorf(
					"%s: client name %q must be a valid DNS-like label (letters, digits, '.', '_', '-')",
					path,
					name,
				),
			)
		}
		if !ValidOIDCIssuer(c.Issuer) {
			errs = append(errs, fmt.Errorf("%s.issuer must use https://", p))
		}
		if strings.TrimSpace(c.ClientID) == "" {
			errs = append(errs, fmt.Errorf("%s.clientID is required", p))
		}
		if strings.TrimSpace(c.ClientSecretRef.Name) == "" {
			errs = append(errs, fmt.Errorf("%s.clientSecretRef.name is required", p))
		}
		if strings.TrimSpace(c.CookieSecretRef.Name) == "" {
			errs = append(errs, fmt.Errorf("%s.cookieSecretRef.name is required", p))
		}
		if c.RedirectURL != "" {
			if !ValidOIDCRedirect(c.RedirectURL) {
				errs = append(
					errs,
					fmt.Errorf(
						"%s.redirectURL must be a valid https:// URL with path (http:// allowed only for loopback)",
						p,
					),
				)
			}
		}
		if c.SessionTTL.Duration < 0 {
			errs = append(errs, fmt.Errorf("%s.sessionTTL must be non-negative", p))
		}
		errs = append(errs, blankEntryErrs(p+".allowedEmails", c.AllowedEmails)...)
		errs = append(errs, blankEntryErrs(p+".allowedDomains", c.AllowedDomains)...)
		errs = append(errs, blankEntryErrs(p+".allowedGroups", c.AllowedGroups)...)
	}
	return errors.Join(errs...)
}

func validateUI(
	path string,
	ui *UISpec,
	oidcClients map[string]OIDCClientConfig,
	usedPorts map[int]string,
) error {
	var errs []error
	switch ui.Mode {
	case "", UIModeOff:
		return nil
	case UIModeView, UIModeToggle, UIModeRoutes, UIModeNetworks, UIModeAdmin:
	default:
		errs = append(errs, fmt.Errorf("%s.mode %q is invalid", path, ui.Mode))
	}
	errs = append(errs, validateBindEndpoint(path, ui.Address, ui.Port, ui.Sources, usedPorts)...)
	if ui.TLS != nil {
		if err := validateListenerTLS(path+".tls", ui.TLS); err != nil {
			errs = append(errs, err)
		}
	}
	if ui.Exposure != nil {
		if err := validateExposure(path+".exposure", ui.Exposure); err != nil {
			errs = append(errs, err)
		}
	}
	if ui.PublicOrigin != "" {
		u, err := url.Parse(ui.PublicOrigin)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
			(u.Path != "" && u.Path != "/") ||
			strings.ContainsAny(ui.PublicOrigin, "?#") {
			errs = append(errs, fmt.Errorf("%s.publicOrigin must be an HTTPS origin", path))
		}
	}
	for _, ref := range ui.DynamicOIDCClients {
		c, ok := oidcClients[ref]
		if !ok || c.RedirectURL == "" {
			errs = append(
				errs,
				fmt.Errorf(
					"%s.dynamicOIDCClients: %q requires a configured client with redirectURL",
					path,
					ref,
				),
			)
		}
	}
	if h := ui.DynamicTrustedHeader; h != nil {
		if h.From == nil || h.From.MTLS != nil || len(h.From.CIDRs) == 0 ||
			strings.TrimSpace(h.UserHeader) == "" {
			errs = append(
				errs,
				fmt.Errorf("%s.dynamicTrustedHeader requires userHeader and from.cidrs only", path),
			)
		} else {
			for _, raw := range h.From.CIDRs {
				if !NarrowProxyPrefix(raw) {
					errs = append(
						errs,
						fmt.Errorf(
							"%s.dynamicTrustedHeader: invalid or broad proxy prefix %q",
							path,
							raw,
						),
					)
				}
			}
		}
	}
	publicUI := IsPublicExposure(ui.Sources, ui.Exposure)
	routeEditingUI := ui.Mode == UIModeRoutes || ui.Mode == UIModeNetworks || ui.Mode == UIModeAdmin
	mutatingUI := ui.Mode == UIModeToggle || routeEditingUI

	if ui.Auth == nil || ui.Auth.Mode == "" {
		errs = append(errs, fmt.Errorf("%s.auth.mode is required when UI is enabled", path))
	} else if ui.Auth.Mode == InboundAuthNone && !ui.Auth.AllowUnauthenticated {
		errs = append(
			errs,
			fmt.Errorf(
				"%s.auth.mode \"none\" requires allowUnauthenticated: true",
				path,
			),
		)
	} else {
		if publicUI && mutatingUI && ui.Auth.Mode == InboundAuthNone {
			errs = append(
				errs,
				fmt.Errorf(
					"%s.auth.mode \"none\" is not permitted for mutating mode %q on public UI exposure",
					path,
					ui.Mode,
				),
			)
		}
		proto := ProtocolHTTP
		if ui.TLS != nil {
			proto = ProtocolHTTPS
		}
		synthetic := &RouteSpec{
			Listen: RouteListenSpec{
				Port:     ui.Port,
				Protocol: proto,
				TLS:      ui.TLS,
			},
			Sources: ui.Sources,
			Auth:    RouteAuthSpec{Inbound: *ui.Auth},
		}
		if err := validateRouteAuth(
			path+".auth",
			synthetic,
			CellRoleDialer,
			publicUI,
			oidcClients,
		); err != nil {
			errs = append(errs, err)
		}
		if publicUI && ui.Auth.Mode == InboundAuthOIDC && ui.Auth.OIDC != nil {
			resolved := ui.Auth.OIDC
			if ref := strings.TrimSpace(ui.Auth.OIDC.ClientRef); ref != "" {
				if client, ok := oidcClients[ref]; ok {
					resolved = client.Merge(ui.Auth.OIDC)
				}
			}
			if !resolved.HasAllowlist() {
				errs = append(
					errs,
					fmt.Errorf(
						"%s.auth.oidc must specify at least one of allowedEmails, allowedDomains, or allowedGroups for public Admin UI exposure",
						path,
					),
				)
			}
		}
	}
	if publicUI && mutatingUI && len(ui.ACLs) == 0 {
		errs = append(
			errs,
			fmt.Errorf(
				"%s.acls must be non-empty for mutating mode %q on public UI exposure",
				path,
				ui.Mode,
			),
		)
	}
	if publicUI && routeEditingUI && len(ui.AllowedUpstreams) == 0 {
		errs = append(
			errs,
			fmt.Errorf(
				"%s.allowedUpstreams must be non-empty for mode %q on public UI exposure",
				path,
				ui.Mode,
			),
		)
	}
	seenACL := make(map[string]struct{}, len(ui.ACLs))
	for i, rule := range ui.ACLs {
		rPath := fmt.Sprintf("%s.acls[%d]", path, i)
		if strings.TrimSpace(rule.Name) == "" {
			errs = append(errs, fmt.Errorf("%s.name is required", rPath))
		} else if _, dup := seenACL[rule.Name]; dup {
			errs = append(errs, fmt.Errorf("%s: duplicate acl name %q", rPath, rule.Name))
		} else {
			seenACL[rule.Name] = struct{}{}
		}
		if len(rule.Subjects.Users) == 0 && len(rule.Subjects.Groups) == 0 {
			errs = append(
				errs,
				fmt.Errorf("%s.subjects must specify at least one user or group", rPath),
			)
		}
		if len(rule.Routes) == 0 {
			errs = append(errs, fmt.Errorf("%s.routes must be non-empty", rPath))
		}
		if len(rule.Actions) == 0 {
			errs = append(errs, fmt.Errorf("%s.actions must be non-empty", rPath))
		}
		for _, act := range rule.Actions {
			switch act {
			case UIActionView, UIActionToggle, UIActionEdit, UIActionDelete, UIActionReload,
				UIActionAdmin:
			default:
				errs = append(errs, fmt.Errorf("%s.actions: invalid action %q", rPath, act))
			}
		}
	}
	if ui.Sources != nil && ui.Sources.CrowdSec != nil && ui.Sources.CrowdSec.Enabled {
		errs = append(
			errs,
			fmt.Errorf("%s.sources.crowdsec is not supported on the Admin UI listener", path),
		)
	}
	for i, pat := range ui.AllowedUpstreams {
		if strings.TrimSpace(pat) == "" {
			errs = append(errs, fmt.Errorf("%s.allowedUpstreams[%d] must be non-empty", path, i))
		}
	}
	return errors.Join(errs...)
}

func validateRoute(
	path string,
	r *RouteSpec,
	cellRole CellRole,
	cellSources *SourcePolicy,
	cellExposure *ExposureSpec,
	oidcClients map[string]OIDCClientConfig,
	seenNames map[string]struct{},
	usedTCPPorts map[int]string,
	usedUDPPorts map[int]string,
	sharedPorts map[int]*sharedPortState,
) error {
	var errs []error

	if strings.TrimSpace(r.Name) == "" {
		errs = append(errs, fmt.Errorf("%s.name is required", path))
	} else if !isValidRouteName(r.Name) {
		errs = append(
			errs,
			fmt.Errorf(
				"%s.name %q must contain only letters, digits, '.', '_', or '-'",
				path,
				r.Name,
			),
		)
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
				sp := sharedPorts[r.Listen.Port]
				canShare := sp != nil && sp.protocol == r.Listen.Protocol &&
					sp.address == r.Listen.Address &&
					!sp.http3 && !r.Listen.HTTP3 &&
					(r.Listen.Protocol == ProtocolHTTP ||
						r.Listen.Protocol == ProtocolHTTPS ||
						r.Listen.Protocol == ProtocolTLSPassthrough)
				shareKeys := buildShareKeys(r)
				if !canShare || len(shareKeys) == 0 || len(sp.keys) == 0 {
					errs = append(
						errs,
						fmt.Errorf(
							"%s.listen.port %d conflicts with %s",
							path,
							r.Listen.Port,
							owner,
						),
					)
				} else {
					for _, lk := range shareKeys {
						if lk == "" {
							errs = append(
								errs,
								fmt.Errorf("%s: empty shared-port host/sni entry", path),
							)
							continue
						}
						if prev, dup := sp.keys[lk]; dup {
							errs = append(
								errs,
								fmt.Errorf(
									"%s: host/path/sni %q on shared port %d conflicts with %s",
									path,
									lk,
									r.Listen.Port,
									prev,
								),
							)
						} else {
							sp.keys[lk] = path
						}
					}
				}
			} else {
				usedTCPPorts[r.Listen.Port] = path
				keys := make(map[string]string)
				for _, lk := range buildShareKeys(r) {
					if lk == "" {
						errs = append(
							errs,
							fmt.Errorf("%s: empty shared-port host/sni entry", path),
						)
						continue
					}
					if _, dup := keys[lk]; dup {
						errs = append(errs, fmt.Errorf("%s: duplicate host/path/sni %q", path, lk))
						continue
					}
					keys[lk] = path
				}
				sharedPorts[r.Listen.Port] = &sharedPortState{
					protocol: r.Listen.Protocol,
					address:  r.Listen.Address,
					http3:    r.Listen.HTTP3,
					owner:    path,
					keys:     keys,
				}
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

	if len(r.Listen.Hosts) > 64 {
		errs = append(errs, fmt.Errorf("%s.listen.hosts exceeds maximum of 64 entries", path))
	}
	if len(r.Listen.Paths) > 64 {
		errs = append(errs, fmt.Errorf("%s.listen.paths exceeds maximum of 64 entries", path))
	}
	if len(r.Listen.Hosts)*max(1, len(r.Listen.Paths)) > 256 {
		errs = append(
			errs,
			fmt.Errorf("%s.listen hosts x paths exceeds maximum of 256 combinations", path),
		)
	}
	if r.Listen.HTTP3 && r.Listen.Protocol != ProtocolHTTPS {
		errs = append(errs, fmt.Errorf("%s.listen.http3 is only valid on https routes", path))
	}
	if r.Listen.HTTP3 && cellRole == CellRoleOverlayListener {
		errs = append(
			errs,
			fmt.Errorf(
				"%s.listen.http3 is not supported on overlay-listener cells",
				path,
			),
		)
	}
	if len(r.Listen.Paths) > 0 {
		if r.Listen.Protocol != ProtocolHTTP && r.Listen.Protocol != ProtocolHTTPS {
			errs = append(
				errs,
				fmt.Errorf("%s.listen.paths is only valid on http or https routes", path),
			)
		}
		for _, p := range r.Listen.Paths {
			if !strings.HasPrefix(strings.TrimSpace(p), "/") {
				errs = append(
					errs,
					fmt.Errorf("%s.listen.paths entry %q must start with '/'", path, p),
				)
			}
		}
	}
	if r.Listen.StripPathPrefix && len(r.Listen.Paths) == 0 {
		errs = append(
			errs,
			fmt.Errorf("%s.listen.stripPathPrefix requires listen.paths to be non-empty", path),
		)
	}

	switch r.Listen.Protocol {
	case ProtocolTCP:
		if r.Listen.TLS != nil {
			errs = append(errs, fmt.Errorf("%s.listen.tls is not allowed for tcp routes", path))
		}
	case ProtocolUDP:
		if cellRole == CellRoleOverlayListener {
			errs = append(
				errs,
				fmt.Errorf(
					"%s.listen.protocol \"udp\" is not supported on overlay-listener cells",
					path,
				),
			)
		}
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
	isL7 := r.Listen.IsL7()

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
		if !validTLSMinVersion(r.Upstream.TLS.MinVersion) {
			errs = append(
				errs,
				fmt.Errorf(
					"%s.upstream.tls.minVersion %q must be \"1.2\" or \"1.3\"",
					path,
					r.Upstream.TLS.MinVersion,
				),
			)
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
		checkL7Limit := func(field string, v int64) {
			if v < 0 {
				errs = append(errs, fmt.Errorf("%s.limits.%s must be non-negative", path, field))
			} else if v > 0 && !isL7 {
				errs = append(
					errs,
					fmt.Errorf(
						"%s.limits.%s is only valid on http, https, or grpc routes",
						path,
						field,
					),
				)
			}
		}
		checkL7Limit("readTimeout", int64(r.Limits.ReadTimeout.Duration))
		checkL7Limit("requestTimeout", int64(r.Limits.RequestTimeout.Duration))
		checkL7Limit("maxRequestBodyBytes", r.Limits.MaxRequestBodyBytes)
		if r.Limits.MaxHeaderBytes < 0 {
			errs = append(errs, fmt.Errorf("%s.limits.maxHeaderBytes must be non-negative", path))
		}
		if r.Limits.RateLimit != nil {
			if !isL7 {
				errs = append(
					errs,
					fmt.Errorf(
						"%s.limits.rateLimit is only valid on http, https, or grpc routes",
						path,
					),
				)
			}
			if r.Limits.RateLimit.RequestsPerSecond <= 0 {
				errs = append(
					errs,
					fmt.Errorf("%s.limits.rateLimit.requestsPerSecond must be > 0", path),
				)
			}
			if r.Limits.RateLimit.Burst < 1 {
				errs = append(errs, fmt.Errorf("%s.limits.rateLimit.burst must be >= 1", path))
			}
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
	if effSources != nil && effSources.CrowdSec != nil && effSources.CrowdSec.Enabled {
		if !isL7 {
			errs = append(
				errs,
				fmt.Errorf(
					"%s: sources.crowdsec is only supported on http, https, or grpc routes",
					path,
				),
			)
		}
	}
	if r.Upstream.HealthCheck != nil && r.Upstream.HealthCheck.Enabled {
		if r.Listen.Protocol == ProtocolUDP {
			errs = append(
				errs,
				fmt.Errorf("%s.upstream.healthCheck is not supported on udp routes", path),
			)
		}
		if p := r.Upstream.HealthCheck.Path; p != "" {
			if (r.Listen.Protocol != ProtocolHTTP && r.Listen.Protocol != ProtocolHTTPS) ||
				r.Upstream.HostHeader == "consumer" ||
				r.Upstream.TLS != nil && r.Upstream.TLS.Mode == "reoriginate" {
				errs = append(
					errs,
					fmt.Errorf(
						"%s.upstream.healthCheck.path requires a plaintext HTTP backend with upstream Host, omit path for TCP checks",
						path,
					),
				)
			}
			if !strings.HasPrefix(p, "/") || hasControlOrSpace(p) {
				errs = append(
					errs,
					fmt.Errorf(
						"%s.upstream.healthCheck.path %q must start with '/' and contain no whitespace or control characters",
						path,
						p,
					),
				)
			}
		}
	}

	publicRoute := IsPublicExposure(effSources, cellExposure)
	if err := validateRouteAuth(path+".auth", r, cellRole, publicRoute, oidcClients); err != nil {
		errs = append(errs, err)
	}

	return errors.Join(errs...)
}

func validateListenerTLS(path string, tls *ListenerTLSConfig) error {
	if tls == nil {
		return fmt.Errorf("%s is required", path)
	}
	var errs []error
	if !validTLSMinVersion(tls.MinVersion) {
		errs = append(
			errs,
			fmt.Errorf("%s.minVersion %q must be \"1.2\" or \"1.3\"", path, tls.MinVersion),
		)
	}
	if tls.ACME != nil && tls.ACME.Enabled {
		if len(tls.ACME.Hosts) == 0 {
			errs = append(
				errs,
				fmt.Errorf("%s.acme.hosts must be non-empty when acme is enabled", path),
			)
		}
		errs = append(errs, blankEntryErrs(path+".acme.hosts", tls.ACME.Hosts)...)
		if tls.ACME.DirectoryURL != "" && !isHTTPSURL(tls.ACME.DirectoryURL) {
			errs = append(errs, fmt.Errorf("%s.acme.directoryURL must use https://", path))
		}
		return errors.Join(errs...)
	}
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

func validateRouteAuth(
	path string,
	r *RouteSpec,
	cellRole CellRole,
	publicExposure bool,
	oidcClients map[string]OIDCClientConfig,
) error {
	var errs []error
	in := &r.Auth.Inbound
	isL7 := r.Listen.IsL7()
	isHTTP := r.Listen.Protocol == ProtocolHTTP || r.Listen.Protocol == ProtocolHTTPS

	// Protocol-scope checks shared by several inbound modes; reported before mode-specific errors.
	switch in.Mode {
	case InboundAuthToken, InboundAuthTrustedHeader, InboundAuthJWT, InboundAuthBasic:
		if !isL7 {
			errs = append(
				errs,
				fmt.Errorf(
					"%s.inbound.mode %q is only valid on http, https, or grpc routes",
					path,
					in.Mode,
				),
			)
		}
	case InboundAuthOIDC, InboundAuthPassword:
		if !isHTTP {
			errs = append(
				errs,
				fmt.Errorf(
					"%s.inbound.mode %q is only valid on http or https routes",
					path,
					in.Mode,
				),
			)
		}
	}

	switch in.Mode {
	case "":
		errs = append(errs, fmt.Errorf("%s.inbound.mode must be stated explicitly", path))
	case InboundAuthNone:
		// Allowed on any route unless upstream injects credentials without AllowUnauthenticated.
	case InboundAuthToken:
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
				errs = append(
					errs,
					cidrErrs(
						path+".inbound.trustedHeader.from.cidrs",
						in.TrustedHeader.From.CIDRs,
					)...,
				)
			}
			if err := validateNonBlankList(
				path+".inbound.trustedHeader.allowedUsers",
				in.TrustedHeader.AllowedUsers,
			); err != nil {
				errs = append(errs, err)
			}
			if err := validateNonBlankList(
				path+".inbound.trustedHeader.allowedGroups",
				in.TrustedHeader.AllowedGroups,
			); err != nil {
				errs = append(errs, err)
			}
		}
	case InboundAuthJWT:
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
			if hasURL && !isHTTPSURL(in.JWT.JWKS.URL) {
				errs = append(
					errs,
					fmt.Errorf("%s.inbound.jwt.jwks.url must use https://", path),
				)
			}
			if err := validateNonBlankList(
				path+".inbound.jwt.allowedUsers",
				in.JWT.AllowedUsers,
			); err != nil {
				errs = append(errs, err)
			}
			if err := validateNonBlankList(
				path+".inbound.jwt.allowedGroups",
				in.JWT.AllowedGroups,
			); err != nil {
				errs = append(errs, err)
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
	case InboundAuthOIDC:
		if in.OIDC == nil {
			errs = append(errs, fmt.Errorf("%s.inbound.oidc is required", path))
		} else {
			effective := in.OIDC
			if ref := strings.TrimSpace(in.OIDC.ClientRef); ref != "" {
				if strings.TrimSpace(in.OIDC.Issuer) != "" {
					errs = append(
						errs,
						fmt.Errorf(
							"%s.inbound.oidc.issuer cannot be set together with clientRef",
							path,
						),
					)
				}
				if strings.TrimSpace(in.OIDC.ClientID) != "" {
					errs = append(
						errs,
						fmt.Errorf(
							"%s.inbound.oidc.clientID cannot be set together with clientRef",
							path,
						),
					)
				}
				if strings.TrimSpace(in.OIDC.ClientSecretRef.Name) != "" ||
					strings.TrimSpace(in.OIDC.ClientSecretRef.Key) != "" {
					errs = append(
						errs,
						fmt.Errorf(
							"%s.inbound.oidc.clientSecretRef cannot be set together with clientRef",
							path,
						),
					)
				}
				if strings.TrimSpace(in.OIDC.CookieSecretRef.Name) != "" ||
					strings.TrimSpace(in.OIDC.CookieSecretRef.Key) != "" {
					errs = append(
						errs,
						fmt.Errorf(
							"%s.inbound.oidc.cookieSecretRef cannot be set together with clientRef",
							path,
						),
					)
				}
				client, ok := oidcClients[ref]
				if !ok {
					errs = append(
						errs,
						fmt.Errorf(
							"%s.inbound.oidc.clientRef %q does not match any entry in spec.oidcClients",
							path,
							ref,
						),
					)
					effective = nil
				} else {
					effective = client.Merge(in.OIDC)
				}
			} else {
				if !ValidOIDCIssuer(in.OIDC.Issuer) {
					errs = append(
						errs,
						fmt.Errorf("%s.inbound.oidc.issuer must use https://", path),
					)
				}
				if strings.TrimSpace(in.OIDC.ClientID) == "" {
					errs = append(errs, fmt.Errorf("%s.inbound.oidc.clientID is required", path))
				}
				if strings.TrimSpace(in.OIDC.ClientSecretRef.Name) == "" {
					errs = append(
						errs,
						fmt.Errorf("%s.inbound.oidc.clientSecretRef.name is required", path),
					)
				}
				if strings.TrimSpace(in.OIDC.CookieSecretRef.Name) == "" {
					errs = append(
						errs,
						fmt.Errorf("%s.inbound.oidc.cookieSecretRef.name is required", path),
					)
				}
			}
			if effective != nil {
				if strings.TrimSpace(effective.RedirectURL) == "" {
					errs = append(errs, fmt.Errorf("%s.inbound.oidc.redirectURL is required", path))
				} else if !ValidOIDCRedirect(effective.RedirectURL) {
					errs = append(
						errs,
						fmt.Errorf(
							"%s.inbound.oidc.redirectURL must be a valid URL with path",
							path,
						),
					)
				}
			}
			if in.OIDC.SessionTTL.Duration < 0 {
				errs = append(
					errs,
					fmt.Errorf("%s.inbound.oidc.sessionTTL must be non-negative", path),
				)
			}
			errs = append(
				errs,
				blankEntryErrs(path+".inbound.oidc.allowedEmails", in.OIDC.AllowedEmails)...,
			)
			errs = append(
				errs,
				blankEntryErrs(path+".inbound.oidc.allowedDomains", in.OIDC.AllowedDomains)...,
			)
			errs = append(
				errs,
				blankEntryErrs(path+".inbound.oidc.allowedGroups", in.OIDC.AllowedGroups)...,
			)
		}
	case InboundAuthOverlayIdentity:
		if cellRole != CellRoleOverlayListener {
			errs = append(
				errs,
				fmt.Errorf(
					"%s.inbound.mode \"overlayIdentity\" requires spec.role \"overlay-listener\"",
					path,
				),
			)
		}
		if r.Listen.Protocol == ProtocolUDP {
			errs = append(
				errs,
				fmt.Errorf(
					"%s.inbound.mode \"overlayIdentity\" is not supported on udp routes",
					path,
				),
			)
		}
		if in.OverlayIdentity == nil ||
			(len(in.OverlayIdentity.AllowedUsers) == 0 &&
				len(in.OverlayIdentity.AllowedNodes) == 0 &&
				len(in.OverlayIdentity.AllowedTags) == 0) {
			errs = append(
				errs,
				fmt.Errorf(
					"%s.inbound.overlayIdentity must specify at least one of allowedUsers, allowedNodes, or allowedTags",
					path,
				),
			)
		} else {
			oiPath := path + ".inbound.overlayIdentity"
			errs = append(
				errs,
				blankEntryErrs(oiPath+".allowedUsers", in.OverlayIdentity.AllowedUsers)...)
			errs = append(
				errs,
				blankEntryErrs(oiPath+".allowedNodes", in.OverlayIdentity.AllowedNodes)...)
			errs = append(
				errs,
				blankEntryErrs(oiPath+".allowedTags", in.OverlayIdentity.AllowedTags)...)
		}
	case InboundAuthPassword:
		if in.Password == nil {
			errs = append(errs, fmt.Errorf("%s.inbound.password is required", path))
		} else {
			if strings.TrimSpace(in.Password.SecretRef.Name) == "" {
				errs = append(
					errs,
					fmt.Errorf("%s.inbound.password.secretRef.name is required", path),
				)
			}
			if strings.TrimSpace(in.Password.CookieSecretRef.Name) == "" {
				errs = append(
					errs,
					fmt.Errorf("%s.inbound.password.cookieSecretRef.name is required", path),
				)
			}
			if in.Password.LoginPath != "" && !strings.HasPrefix(in.Password.LoginPath, "/") {
				errs = append(
					errs,
					fmt.Errorf("%s.inbound.password.loginPath must start with '/'", path),
				)
			}
			if po := strings.TrimSpace(in.Password.PublicOrigin); po != "" {
				u, err := url.Parse(po)
				if err != nil || u.Hostname() == "" || u.User != nil ||
					(u.Path != "" && u.Path != "/") ||
					u.RawQuery != "" ||
					u.Fragment != "" {
					errs = append(
						errs,
						fmt.Errorf(
							"%s.inbound.password.publicOrigin %q must be an origin URL (e.g. https://app.example.com)",
							path,
							in.Password.PublicOrigin,
						),
					)
				} else if u.Scheme != "https" &&
					(u.Scheme != "http" || !IsLoopbackEndpoint(u.Host)) {
					errs = append(
						errs,
						fmt.Errorf(
							"%s.inbound.password.publicOrigin must use https:// (http:// is only allowed for loopback)",
							path,
						),
					)
				}
			} else if publicExposure && !r.Listen.HasTLS() {
				errs = append(
					errs,
					fmt.Errorf(
						"%s.inbound.password requires listener TLS or an https:// publicOrigin on public exposure to enforce Secure session cookies",
						path,
					),
				)
			}
		}
	case InboundAuthBasic:
		if !r.Listen.HasTLS() {
			errs = append(
				errs,
				fmt.Errorf(
					"%s.inbound.mode \"basic\" requires TLS (listen.protocol https or grpc with tls)",
					path,
				),
			)
		}
		if in.Basic == nil {
			errs = append(errs, fmt.Errorf("%s.inbound.basic is required", path))
		} else if len(in.Basic.Users) == 0 {
			errs = append(errs, fmt.Errorf("%s.inbound.basic.users must be non-empty", path))
		} else {
			seenUsers := make(map[string]struct{}, len(in.Basic.Users))
			for i, u := range in.Basic.Users {
				uPath := fmt.Sprintf("%s.inbound.basic.users[%d]", path, i)
				uname := strings.TrimSpace(u.Username)
				if uname == "" || strings.ContainsAny(uname, ":\r\n") {
					errs = append(
						errs,
						fmt.Errorf(
							"%s.username must be non-empty and must not contain ':' or newlines",
							uPath,
						),
					)
				} else if _, dup := seenUsers[uname]; dup {
					errs = append(errs, fmt.Errorf("%s: duplicate username %q", uPath, uname))
				} else {
					seenUsers[uname] = struct{}{}
				}
				if strings.TrimSpace(u.PasswordRef.Name) == "" {
					errs = append(errs, fmt.Errorf("%s.passwordRef.name is required", uPath))
				}
			}
		}
	default:
		errs = append(errs, fmt.Errorf("%s.inbound.mode %q is invalid", path, in.Mode))
	}

	if r.Auth.Upstream != nil {
		up := r.Auth.Upstream
		if up.ForwardIdentity {
			if !isL7 {
				errs = append(
					errs,
					fmt.Errorf(
						"%s.upstream.forwardIdentity is only valid on http, https, or grpc routes",
						path,
					),
				)
			}
			if in.Mode == InboundAuthNone {
				errs = append(
					errs,
					fmt.Errorf(
						"%s.upstream.forwardIdentity requires an authenticated inbound mode",
						path,
					),
				)
			}
		}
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

func isValidRouteName(name string) bool {
	if len(name) == 0 || len(name) > 63 {
		return false
	}
	for i := range len(name) {
		ch := name[i]
		isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9')
		if i == 0 && !isAlphaNum {
			return false
		}
		if !isAlphaNum && ch != '.' && ch != '_' && ch != '-' {
			return false
		}
	}
	return true
}

func buildShareKeys(r *RouteSpec) []string {
	if r.Listen.Protocol == ProtocolTLSPassthrough {
		out := make([]string, 0, len(r.Listen.SNI))
		for _, s := range r.Listen.SNI {
			out = append(out, strings.ToLower(strings.TrimSpace(s)))
		}
		return out
	}
	paths := r.Listen.Paths
	if len(paths) == 0 {
		paths = []string{"/"}
	}
	out := make([]string, 0, len(r.Listen.Hosts)*len(paths))
	for _, h := range r.Listen.Hosts {
		lh := canonicalShareHost(h)
		if lh == "" {
			out = append(out, "")
			continue
		}
		for _, p := range paths {
			np := strings.TrimRight(strings.TrimSpace(p), "/")
			if np == "" {
				np = "/"
			}
			out = append(out, lh+"|"+np)
		}
	}
	return out
}

func canonicalShareHost(hostport string) string {
	hostport = strings.TrimSpace(hostport)
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		hostport = host
	}
	return strings.ToLower(strings.TrimSuffix(hostport, "."))
}

// NarrowProxyPrefix restricts trusted edges to a subnet no larger than /24 or /64.
func NarrowProxyPrefix(raw string) bool {
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return false
	}
	if p.Addr().Is4In6() {
		return p.Bits() >= 120
	}
	if p.Addr().Is4() {
		return p.Bits() >= 24
	}
	return p.Bits() >= 64
}

func ValidOIDCIssuer(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil &&
		!strings.ContainsAny(raw, "?#")
}

func ValidOIDCRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || strings.Contains(u.Path, "//") || strings.ContainsAny(u.Path, ";\\") ||
		strings.Contains(strings.ToLower(u.EscapedPath()), "%2f") {
		return false
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return u.Hostname() != "" && u.Path != "" && u.User == nil &&
		!strings.Contains(raw, "#") &&
		(u.Scheme == "https" || (u.Scheme == "http" && IsLoopbackEndpoint(u.Hostname())))
}

// ValidateListenerAuth applies the same inbound policy to Fleet and Cell HTTP listeners.
// A terminating edge can protect bearer credentials but cannot authenticate a TLS peer locally.
func ValidateListenerAuth(in InboundAuthSpec, tls *ListenerTLSConfig, edge, public bool) error {
	proto := ProtocolHTTP
	if tls != nil {
		if err := validateListenerTLS("tls", tls); err != nil {
			return err
		}
		proto = ProtocolHTTPS
	} else if edge && (in.Mode == InboundAuthToken || in.Mode == InboundAuthBasic) {
		proto = ProtocolHTTPS
	}
	return validateRouteAuth(
		"auth",
		&RouteSpec{
			Listen: RouteListenSpec{Protocol: proto, TLS: tls},
			Auth:   RouteAuthSpec{Inbound: in},
		},
		CellRoleDialer,
		public,
		nil,
	)
}

// Shared listeners dispatch by longest prefix before authentication. A callback must
// reach its own route, including when a more specific sibling is disabled.
func (s *CellSpec) validateCallbacks(g ListenerGroup) error {
	for _, entry := range g.Entries {
		r := entry.Route
		if r.Auth.Inbound.Mode != InboundAuthOIDC {
			continue
		}
		o, err := s.ResolveOIDC(r.Auth.Inbound.OIDC)
		if err != nil || o == nil || !ValidOIDCRedirect(o.RedirectURL) {
			continue
		}
		u, _ := url.Parse(o.RedirectURL)
		host := canonicalShareHost(u.Host)
		for _, path := range []string{u.Path, strings.TrimRight(u.Path, "/") + "/logout"} {
			if sharedPathOwner(g, host, path) != r.Name {
				return fmt.Errorf(
					"route %q: OIDC callback and logout must dispatch to their own host and path on shared listener",
					r.Name,
				)
			}
		}
	}
	return nil
}

func sharedPathOwner(g ListenerGroup, host, path string) string {
	owner, best := "", -1
	for _, other := range g.Entries {
		for _, key := range buildShareKeys(&other.Route) {
			h, prefix, ok := strings.Cut(key, "|")
			if !ok || h != host {
				continue
			}
			if (prefix == "/" || path == prefix || strings.HasPrefix(path, prefix+"/")) &&
				len(prefix) > best {
				owner, best = other.Route.Name, len(prefix)
			}
		}
	}
	return owner
}
