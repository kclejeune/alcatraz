package v1alpha1

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	Group      = "alcatraz.kclj.io"
	Version    = "v1alpha1"
	APIVersion = Group + "/" + Version
	KindCell   = "Cell"

	DefaultEphemeralTTL = 24 * time.Hour
)

// Protocol defines the listener/proxy protocol for a route.
type Protocol string

const (
	ProtocolTCP            Protocol = "tcp"
	ProtocolUDP            Protocol = "udp"
	ProtocolTLSPassthrough Protocol = "tls-passthrough"
	ProtocolHTTP           Protocol = "http"
	ProtocolHTTPS          Protocol = "https"
	ProtocolGRPC           Protocol = "grpc"
)

// LifecycleMode defines whether a cell is persistent or ephemeral (TTL-bounded).
type LifecycleMode string

const (
	LifecyclePersistent LifecycleMode = "persistent"
	LifecycleEphemeral  LifecycleMode = "ephemeral"
)

// CellRole defines whether a cell dials out to an untrusted overlay ("dialer", default)
// or listens on a trusted overlay with peer identity verification ("overlay-listener").
type CellRole string

const (
	CellRoleDialer          CellRole = "dialer"
	CellRoleOverlayListener CellRole = "overlay-listener"
)

// UIMode defines the declarative capability ceiling for the opt-in Admin UI.
type UIMode string

const (
	UIModeOff      UIMode = "off"
	UIModeView     UIMode = "view"
	UIModeToggle   UIMode = "toggle"
	UIModeRoutes   UIMode = "routes"
	UIModeNetworks UIMode = "networks"
	UIModeAdmin    UIMode = "admin"
)

// InboundAuthMode defines how consumer-to-cell requests are authenticated.
type InboundAuthMode string

const (
	InboundAuthNone            InboundAuthMode = "none"
	InboundAuthToken           InboundAuthMode = "token"
	InboundAuthTrustedHeader   InboundAuthMode = "trustedHeader"
	InboundAuthJWT             InboundAuthMode = "jwt"
	InboundAuthMTLS            InboundAuthMode = "mtls"
	InboundAuthOIDC            InboundAuthMode = "oidc"
	InboundAuthOverlayIdentity InboundAuthMode = "overlayIdentity"
	InboundAuthPassword        InboundAuthMode = "password"
	InboundAuthBasic           InboundAuthMode = "basic"
)

// UpstreamAuthMode defines how cell-to-upstream requests are authenticated.
type UpstreamAuthMode string

const (
	UpstreamAuthPassthrough  UpstreamAuthMode = "passthrough"
	UpstreamAuthInjectHeader UpstreamAuthMode = "injectHeader"
	UpstreamAuthMTLS         UpstreamAuthMode = "mtls"
)

// ObjectMeta holds minimal Kubernetes-compatible metadata shared across all targets.
type ObjectMeta struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// Cell is the top-level configuration schema shared by file configs, NixOS, Compose, and
// Kubernetes.
type Cell struct {
	APIVersion string     `json:"apiVersion"`
	Kind       string     `json:"kind"`
	Metadata   ObjectMeta `json:"metadata"`
	Spec       CellSpec   `json:"spec"`
	Status     CellStatus `json:"status,omitempty"`
}

// CellSpec defines the desired state of a Cell.
type CellSpec struct {
	Enabled     *bool                       `json:"enabled,omitempty"`
	Role        CellRole                    `json:"role,omitempty"`
	Listen      *ListenDefaults             `json:"listen,omitempty"`
	Metrics     *EndpointConfig             `json:"metrics,omitempty"`
	Health      *EndpointConfig             `json:"health,omitempty"`
	UI          *UISpec                     `json:"ui,omitempty"`
	Telemetry   *TelemetrySpec              `json:"telemetry,omitempty"`
	Overlay     OverlaySpec                 `json:"overlay"`
	Lifecycle   LifecycleSpec               `json:"lifecycle,omitempty"`
	Isolation   string                      `json:"isolation,omitempty"`
	Sources     *SourcePolicy               `json:"sources,omitempty"`
	Exposure    *ExposureSpec               `json:"exposure,omitempty"`
	Resources   *CellResources              `json:"resources,omitempty"`
	OIDCClients map[string]OIDCClientConfig `json:"oidcClients,omitempty"`
	Routes      []RouteSpec                 `json:"routes"`
}

// CellResources configures Kubernetes container resource requests/limits and ephemeral state
// emptyDir size caps (ignored on Compose and NixOS).
type CellResources struct {
	Requests       *ResourceQuantities `json:"requests,omitempty"`
	Limits         *ResourceQuantities `json:"limits,omitempty"`
	StateSizeLimit string              `json:"stateSizeLimit,omitempty"`
}

// ResourceQuantities specifies Kubernetes resource quantities (e.g. "50m", "64Mi").
type ResourceQuantities struct {
	CPU              string `json:"cpu,omitempty"`
	Memory           string `json:"memory,omitempty"`
	EphemeralStorage string `json:"ephemeralStorage,omitempty"`
}

// EffectiveRole returns the cell role, defaulting to dialer when unset.
func (s *CellSpec) EffectiveRole() CellRole {
	if s.Role == "" {
		return CellRoleDialer
	}
	return s.Role
}

// UISpec configures the opt-in embedded Admin UI with a declarative mode ceiling.
type UISpec struct {
	PublicOrigin                      string                   `json:"publicOrigin,omitempty"`
	Mode                              UIMode                   `json:"mode,omitempty"`
	Address                           string                   `json:"address,omitempty"`
	Port                              int                      `json:"port,omitempty"`
	Sources                           *SourcePolicy            `json:"sources,omitempty"`
	Auth                              *InboundAuthSpec         `json:"auth,omitempty"`
	TLS                               *ListenerTLSConfig       `json:"tls,omitempty"`
	Exposure                          *ExposureSpec            `json:"exposure,omitempty"`
	ACLs                              []UIACLRule              `json:"acls,omitempty"`
	AllowedUpstreams                  []string                 `json:"allowedUpstreams,omitempty"`
	DynamicOIDCClients                []string                 `json:"dynamicOIDCClients,omitempty"`
	DynamicTrustedHeader              *TrustedHeaderAuthConfig `json:"dynamicTrustedHeader,omitempty"`
	AllowUnauthenticatedDynamicRoutes bool                     `json:"allowUnauthenticatedDynamicRoutes,omitempty"`
}

// UIAction is a permission granted by a UI ACL rule (always capped by spec.ui.mode).
type UIAction string

const (
	UIActionView   UIAction = "view"
	UIActionToggle UIAction = "toggle"
	UIActionEdit   UIAction = "edit"
	UIActionDelete UIAction = "delete"
	UIActionReload UIAction = "reload"
	UIActionAdmin  UIAction = "admin"
)

// UIACLSubject matches authenticated users and/or groups.
type UIACLSubject struct {
	Users  []string `json:"users,omitempty"`
	Groups []string `json:"groups,omitempty"`
}

// UIACLRule grants user/group permissions over routes and overlay providers.
// When spec.ui.acls is non-empty, access is default-deny and intersected with spec.ui.mode.
type UIACLRule struct {
	Name      string       `json:"name"`
	Subjects  UIACLSubject `json:"subjects"`
	Routes    []string     `json:"routes"`
	Providers []string     `json:"providers,omitempty"`
	Actions   []UIAction   `json:"actions"`
}

// IsEnabled reports whether the Admin UI is configured and not switched off.
func (u *UISpec) IsEnabled() bool {
	return u != nil && u.Mode != "" && u.Mode != UIModeOff
}

// EffectiveAddress resolves the UI bind address, falling back to the cell default.
func (u *UISpec) EffectiveAddress(cellDefault string) string {
	if u != nil && u.Address != "" {
		return u.Address
	}
	return cellDefault
}

// IsEnabled returns whether the cell is enabled (defaults to true).
func (s *CellSpec) IsEnabled() bool {
	return s.Enabled == nil || *s.Enabled
}

// ListenDefaults sets the default bind address for routes, health, and metrics listeners.
type ListenDefaults struct {
	Address string `json:"address,omitempty"`
}

// EndpointConfig configures a secondary listener (health or metrics).
type EndpointConfig struct {
	Address string        `json:"address,omitempty"`
	Port    int           `json:"port"`
	Sources *SourcePolicy `json:"sources,omitempty"`
}

// EffectiveAddress resolves the bind address for an endpoint, falling back to the cell default.
func (e *EndpointConfig) EffectiveAddress(cellDefault string) string {
	if e != nil && e.Address != "" {
		return e.Address
	}
	return cellDefault
}

// TelemetrySpec configures optional OpenTelemetry trace export.
type TelemetrySpec struct {
	OTLP                *OTLPSpec `json:"otlp,omitempty"`
	SampleRate          *float64  `json:"sampleRate,omitempty"`
	PropagateToUpstream bool      `json:"propagateToUpstream,omitempty"`
}

// EffectiveSampleRate returns the configured sample rate, defaulting to 1.0.
func (t *TelemetrySpec) EffectiveSampleRate() float64 {
	if t == nil || t.SampleRate == nil {
		return 1.0
	}
	return *t.SampleRate
}

// OTLPSpec configures an OTLP trace exporter endpoint.
type OTLPSpec struct {
	Endpoint   string     `json:"endpoint"`
	Protocol   string     `json:"protocol,omitempty"` // "grpc" | "http" (default "grpc")
	Insecure   bool       `json:"insecure,omitempty"`
	CARef      *SecretRef `json:"caRef,omitempty"`
	HeadersRef *SecretRef `json:"headersRef,omitempty"`
}

// SecretRef identifies a single secret value across Kubernetes, Compose, and NixOS.
type SecretRef struct {
	Name string `json:"name"`
	Key  string `json:"key,omitempty"`
}

// OverlaySpec configures which overlay driver the cell joins and its credentials.
type OverlaySpec struct {
	Driver         string          `json:"driver"`
	CredentialsRef *SecretRef      `json:"credentialsRef,omitempty"`
	Tailscale      json.RawMessage `json:"tailscale,omitempty"`
	WireGuard      json.RawMessage `json:"wireguard,omitempty"`
	NetBird        json.RawMessage `json:"netbird,omitempty"`
}

// DriverConfig returns the raw JSON config block matching OverlaySpec.Driver.
func (o *OverlaySpec) DriverConfig() json.RawMessage {
	switch o.Driver {
	case "tailscale":
		return o.Tailscale
	case "wireguard":
		return o.WireGuard
	case "netbird":
		return o.NetBird
	default:
		return nil
	}
}

// LifecycleSpec controls persistent vs. ephemeral TTL behavior.
type LifecycleSpec struct {
	Mode              LifecycleMode `json:"mode,omitempty"`
	TTL               Duration      `json:"ttl,omitempty"`
	DeleteCredentials bool          `json:"deleteCredentials,omitempty"`
}

// EffectiveMode returns the lifecycle mode, defaulting to persistent when unset.
func (l *LifecycleSpec) EffectiveMode() LifecycleMode {
	if l.Mode == "" {
		return LifecyclePersistent
	}
	return l.Mode
}

// EffectiveTTL returns the TTL for an ephemeral cell, defaulting to 24h when unset.
func (l *LifecycleSpec) EffectiveTTL() time.Duration {
	if l.EffectiveMode() != LifecycleEphemeral {
		return 0
	}
	if l.TTL.Duration <= 0 {
		return DefaultEphemeralTTL
	}
	return l.TTL.Duration
}

// SourcePolicy controls source CIDR allowlists, optional PROXY protocol v2 parsing, and optional
// CrowdSec LAPI ban enforcement.
type SourcePolicy struct {
	CIDRs         []string           `json:"cidrs,omitempty"`
	ProxyProtocol *ProxyProtocolSpec `json:"proxyProtocol,omitempty"`
	CrowdSec      *CrowdSecConfig    `json:"crowdsec,omitempty"`
}

// CrowdSecConfig configures an opt-in CrowdSec LAPI bouncer polling /v1/decisions/stream.
type CrowdSecConfig struct {
	Enabled      bool      `json:"enabled"`
	LAPIURL      string    `json:"lapiURL,omitempty"`
	APIKeyRef    SecretRef `json:"apiKeyRef,omitempty"`
	PollInterval Duration  `json:"pollInterval,omitempty"` // default 15s
	FailClosed   bool      `json:"failClosed,omitempty"`
}

// ProxyProtocolSpec configures PROXY protocol v2 parsing from trusted L4 proxies.
type ProxyProtocolSpec struct {
	Version        string   `json:"version,omitempty"`
	TrustedProxies []string `json:"trustedProxies"`
}

// ExposureSpec configures Kubernetes Service exposure (ignored on Compose and NixOS).
type ExposureSpec struct {
	ServiceType           string            `json:"serviceType,omitempty"`
	ExternalTrafficPolicy string            `json:"externalTrafficPolicy,omitempty"`
	Annotations           map[string]string `json:"annotations,omitempty"`
}

// RouteSpec maps one consumer-side listener to one declared overlay upstream.
type RouteSpec struct {
	Name     string          `json:"name"`
	Enabled  *bool           `json:"enabled,omitempty"`
	Listen   RouteListenSpec `json:"listen"`
	Upstream UpstreamSpec    `json:"upstream"`
	Sources  *SourcePolicy   `json:"sources,omitempty"`
	Auth     RouteAuthSpec   `json:"auth"`
	Limits   *RouteLimits    `json:"limits,omitempty"`
}

// IsEnabled returns whether the route is enabled (defaults to true).
func (r *RouteSpec) IsEnabled() bool {
	return r.Enabled == nil || *r.Enabled
}

// EffectiveSources returns the route's effective source policy, inheriting cell defaults when
// unset.
func (r *RouteSpec) EffectiveSources(cellDefault *SourcePolicy) *SourcePolicy {
	if r.Sources == nil {
		return cellDefault
	}
	res := &SourcePolicy{
		CIDRs:         r.Sources.CIDRs,
		ProxyProtocol: r.Sources.ProxyProtocol,
		CrowdSec:      r.Sources.CrowdSec,
	}
	if len(res.CIDRs) == 0 && cellDefault != nil {
		res.CIDRs = cellDefault.CIDRs
	}
	if res.ProxyProtocol == nil && cellDefault != nil {
		res.ProxyProtocol = cellDefault.ProxyProtocol
	}
	if res.CrowdSec == nil && cellDefault != nil {
		res.CrowdSec = cellDefault.CrowdSec
	}
	return res
}

// EffectiveAddress resolves the route bind address, falling back to the cell default.
func (r *RouteSpec) EffectiveAddress(cellDefault string) string {
	if r.Listen.Address != "" {
		return r.Listen.Address
	}
	return cellDefault
}

// RouteListenSpec configures the consumer-facing listener for a route.
type RouteListenSpec struct {
	Address         string             `json:"address,omitempty"`
	Port            int                `json:"port"`
	Protocol        Protocol           `json:"protocol"`
	TLS             *ListenerTLSConfig `json:"tls,omitempty"`
	SNI             []string           `json:"sni,omitempty"`
	Hosts           []string           `json:"hosts,omitempty"`
	Paths           []string           `json:"paths,omitempty"`
	StripPathPrefix bool               `json:"stripPathPrefix,omitempty"`
	HTTP3           bool               `json:"http3,omitempty"`
}

// HasTLS returns true if the listener terminates TLS.
func (l *RouteListenSpec) HasTLS() bool {
	if l.Protocol == ProtocolHTTPS {
		return true
	}
	return l.Protocol == ProtocolGRPC && l.TLS != nil
}

// IsL7 reports whether the route is proxied at the HTTP layer (http, https, or grpc).
func (l *RouteListenSpec) IsL7() bool {
	return l.Protocol == ProtocolHTTP || l.Protocol == ProtocolHTTPS || l.Protocol == ProtocolGRPC
}

// ListenerTLSConfig specifies single-value certificate and key secret references or ACME
// automation.
type ListenerTLSConfig struct {
	CertRef    SecretRef   `json:"certRef,omitempty"`
	KeyRef     SecretRef   `json:"keyRef,omitempty"`
	ACME       *ACMEConfig `json:"acme,omitempty"`
	MinVersion string      `json:"minVersion,omitempty"` // "1.2" (default) | "1.3"
}

// ACMEConfig configures automated TLS certificate provisioning via ACME (e.g. Let's Encrypt).
type ACMEConfig struct {
	Enabled      bool     `json:"enabled"`
	Email        string   `json:"email,omitempty"`
	DirectoryURL string   `json:"directoryURL,omitempty"`
	Hosts        []string `json:"hosts,omitempty"`
	CacheDir     string   `json:"cacheDir,omitempty"`
}

// UpstreamSpec identifies the single overlay destination for a route.
type UpstreamSpec struct {
	Host        string               `json:"host"`
	Port        int                  `json:"port"`
	TLS         *UpstreamTLSConfig   `json:"tls,omitempty"`
	HostHeader  string               `json:"hostHeader,omitempty"`
	HealthCheck *UpstreamHealthCheck `json:"healthCheck,omitempty"`
}

// UpstreamHealthCheck configures lightweight periodic reachability probing for an upstream over
// the overlay netstack.
type UpstreamHealthCheck struct {
	Enabled  bool     `json:"enabled"`
	Interval Duration `json:"interval,omitempty"` // default 30s
	Timeout  Duration `json:"timeout,omitempty"`  // default 3s
	Path     string   `json:"path,omitempty"`     // optional HTTP GET path; empty means TCP dial
}

// UpstreamTLSConfig configures TLS between the cell and the overlay upstream.
type UpstreamTLSConfig struct {
	Mode       string     `json:"mode,omitempty"` // "none" | "reoriginate"
	ServerName string     `json:"serverName,omitempty"`
	CARef      *SecretRef `json:"caRef,omitempty"`
	MinVersion string     `json:"minVersion,omitempty"` // "1.2" (default) | "1.3"
}

// RouteAuthSpec configures inbound (consumer-to-cell) and upstream (cell-to-upstream) auth.
type RouteAuthSpec struct {
	Inbound  InboundAuthSpec   `json:"inbound"`
	Upstream *UpstreamAuthSpec `json:"upstream,omitempty"`
}

// InboundAuthSpec configures how consumers authenticate to the cell.
type InboundAuthSpec struct {
	Mode                 InboundAuthMode            `json:"mode"`
	AllowUnauthenticated bool                       `json:"allowUnauthenticated,omitempty"`
	Token                *TokenAuthConfig           `json:"token,omitempty"`
	TrustedHeader        *TrustedHeaderAuthConfig   `json:"trustedHeader,omitempty"`
	JWT                  *JWTAuthConfig             `json:"jwt,omitempty"`
	MTLS                 *MTLSAuthConfig            `json:"mtls,omitempty"`
	OIDC                 *OIDCAuthConfig            `json:"oidc,omitempty"`
	OverlayIdentity      *OverlayIdentityAuthConfig `json:"overlayIdentity,omitempty"`
	Password             *PasswordAuthConfig        `json:"password,omitempty"`
	Basic                *BasicAuthConfig           `json:"basic,omitempty"`
}

// BasicAuthConfig protects an HTTP/HTTPS/gRPC route with HTTP Basic Authentication.
type BasicAuthConfig struct {
	Realm string          `json:"realm,omitempty"`
	Users []BasicAuthUser `json:"users"`
}

// BasicAuthUser binds a username to a secret password reference and optional ACL groups.
type BasicAuthUser struct {
	Username    string    `json:"username"`
	PasswordRef SecretRef `json:"passwordRef"`
	Groups      []string  `json:"groups,omitempty"`
}

// PasswordAuthConfig protects an HTTP/HTTPS route with a lightweight shared PIN or password form
// and an AES-GCM encrypted session cookie.
type PasswordAuthConfig struct {
	SecretRef       SecretRef `json:"secretRef"`
	CookieSecretRef SecretRef `json:"cookieSecretRef"`
	SessionTTL      Duration  `json:"sessionTTL,omitempty"`
	LoginPath       string    `json:"loginPath,omitempty"`
	Title           string    `json:"title,omitempty"`
	PublicOrigin    string    `json:"publicOrigin,omitempty"`
}

// OIDCClientConfig defines a reusable instance-level OIDC client under spec.oidcClients.
// Routes and spec.ui.auth can reference it by name via oidc.clientRef to share issuer, client
// credentials, cookie encryption key, and discovery/JWKS caches across multiple listeners.
type OIDCClientConfig struct {
	Issuer          string    `json:"issuer"`
	ClientID        string    `json:"clientID"`
	ClientSecretRef SecretRef `json:"clientSecretRef"`
	RedirectURL     string    `json:"redirectURL,omitempty"`
	Scopes          []string  `json:"scopes,omitempty"`
	CookieSecretRef SecretRef `json:"cookieSecretRef"`
	SessionTTL      Duration  `json:"sessionTTL,omitempty"`
	AllowedEmails   []string  `json:"allowedEmails,omitempty"`
	AllowedDomains  []string  `json:"allowedDomains,omitempty"`
	AllowedGroups   []string  `json:"allowedGroups,omitempty"`
}

// Merge returns the effective OIDCAuthConfig produced by applying per-route or per-UI overrides
// on top of this instance-level client definition. If override specifies any allowlist (emails,
// domains, or groups), it replaces the client's default allowlists rather than widening them.
func (c OIDCClientConfig) Merge(override *OIDCAuthConfig) *OIDCAuthConfig {
	out := &OIDCAuthConfig{
		Issuer:          c.Issuer,
		ClientID:        c.ClientID,
		ClientSecretRef: c.ClientSecretRef,
		RedirectURL:     c.RedirectURL,
		Scopes:          append([]string(nil), c.Scopes...),
		CookieSecretRef: c.CookieSecretRef,
		SessionTTL:      c.SessionTTL,
		AllowedEmails:   append([]string(nil), c.AllowedEmails...),
		AllowedDomains:  append([]string(nil), c.AllowedDomains...),
		AllowedGroups:   append([]string(nil), c.AllowedGroups...),
	}
	if override == nil {
		return out
	}
	out.ClientRef = strings.TrimSpace(override.ClientRef)
	if strings.TrimSpace(override.RedirectURL) != "" {
		out.RedirectURL = override.RedirectURL
	}
	if len(override.Scopes) > 0 {
		out.Scopes = append([]string(nil), override.Scopes...)
	}
	if override.SessionTTL.Duration > 0 {
		out.SessionTTL = override.SessionTTL
	}
	if override.HasAllowlist() {
		out.AllowedEmails = append([]string(nil), override.AllowedEmails...)
		out.AllowedDomains = append([]string(nil), override.AllowedDomains...)
		out.AllowedGroups = append([]string(nil), override.AllowedGroups...)
	}
	return out
}

// ResolveOIDC resolves cfg against s.OIDCClients when cfg.ClientRef is set, or returns cfg as-is
// for inline OIDC configurations.
func (s *CellSpec) ResolveOIDC(cfg *OIDCAuthConfig) (*OIDCAuthConfig, error) {
	if cfg == nil {
		return nil, nil
	}
	ref := strings.TrimSpace(cfg.ClientRef)
	if ref == "" {
		return cfg, nil
	}
	if s == nil {
		return nil, fmt.Errorf("unknown oidc clientRef %q", ref)
	}
	client, ok := s.OIDCClients[ref]
	if !ok {
		return nil, fmt.Errorf("unknown oidc clientRef %q", ref)
	}
	return client.Merge(cfg), nil
}

// OIDCAuthConfig authenticates browser callers via OIDC Authorization Code + PKCE flow.
// Either configure issuer/clientID/clientSecretRef/cookieSecretRef inline, or set clientRef to
// reuse a named instance-level client from spec.oidcClients.
type OIDCAuthConfig struct {
	ClientRef       string    `json:"clientRef,omitempty"`
	Issuer          string    `json:"issuer,omitempty"`
	ClientID        string    `json:"clientID,omitempty"`
	ClientSecretRef SecretRef `json:"clientSecretRef,omitempty,omitzero"`
	RedirectURL     string    `json:"redirectURL,omitempty"`
	Scopes          []string  `json:"scopes,omitempty"`
	CookieSecretRef SecretRef `json:"cookieSecretRef,omitempty,omitzero"`
	SessionTTL      Duration  `json:"sessionTTL,omitempty"`
	AllowedEmails   []string  `json:"allowedEmails,omitempty"`
	AllowedDomains  []string  `json:"allowedDomains,omitempty"`
	AllowedGroups   []string  `json:"allowedGroups,omitempty"`
}

// HasAllowlist reports whether access is restricted to specific emails, domains, or groups. Without
// one, every user of the issuer is accepted.
func (o *OIDCAuthConfig) HasAllowlist() bool {
	return len(o.AllowedEmails) > 0 || len(o.AllowedDomains) > 0 || len(o.AllowedGroups) > 0
}

// OverlayIdentityAuthConfig authenticates callers on an overlay-listener cell by verified peer
// identity.
type OverlayIdentityAuthConfig struct {
	AllowedUsers []string `json:"allowedUsers,omitempty"`
	AllowedNodes []string `json:"allowedNodes,omitempty"`
	AllowedTags  []string `json:"allowedTags,omitempty"`
}

// TokenAuthConfig authenticates consumers using named shared secrets in a header.
type TokenAuthConfig struct {
	Header string       `json:"header,omitempty"`
	Tokens []NamedToken `json:"tokens"`
}

// NamedToken binds a logical token name (for audit logs and rotation) to a secret.
type NamedToken struct {
	Name      string    `json:"name"`
	SecretRef SecretRef `json:"secretRef"`
}

// TrustedHeaderAuthConfig trusts identity headers asserted by a verified upstream proxy.
type TrustedHeaderAuthConfig struct {
	UserHeader    string            `json:"userHeader"`
	GroupsHeader  string            `json:"groupsHeader,omitempty"`
	From          *TrustedProxySpec `json:"from"`
	AllowedUsers  []string          `json:"allowedUsers,omitempty"`
	AllowedGroups []string          `json:"allowedGroups,omitempty"`
}

// TrustedProxySpec identifies the L7 auth proxy allowed to assert trusted identity headers.
type TrustedProxySpec struct {
	MTLS  *MTLSAuthConfig `json:"mtls,omitempty"`
	CIDRs []string        `json:"cidrs,omitempty"`
}

// JWTAuthConfig verifies signed JWT assertions (e.g. Cloudflare Access or OIDC).
type JWTAuthConfig struct {
	Header        string     `json:"header,omitempty"`
	Issuer        string     `json:"issuer"`
	Audiences     []string   `json:"audiences"`
	JWKS          JWKSConfig `json:"jwks"`
	GroupsClaim   string     `json:"groupsClaim,omitempty"` // default "groups"
	AllowedUsers  []string   `json:"allowedUsers,omitempty"`
	AllowedGroups []string   `json:"allowedGroups,omitempty"`
}

// JWKSConfig supplies JWT verification keys from a remote URL or a static secret.
type JWKSConfig struct {
	URL       string     `json:"url,omitempty"`
	SecretRef *SecretRef `json:"secretRef,omitempty"`
}

// MTLSAuthConfig verifies client certificates against a CA bundle and SAN allowlist.
type MTLSAuthConfig struct {
	CARef       SecretRef     `json:"caRef"`
	AllowedSANs *SANAllowlist `json:"allowedSANs,omitempty"`
	AnyFromCA   bool          `json:"anyFromCA,omitempty"`
}

// SANAllowlist restricts client certificates by DNS or URI Subject Alternative Names.
type SANAllowlist struct {
	DNS []string `json:"dns,omitempty"`
	URI []string `json:"uri,omitempty"`
}

// UpstreamAuthSpec configures credentials presented by the cell to the upstream.
type UpstreamAuthSpec struct {
	Mode            UpstreamAuthMode    `json:"mode"`
	StripHeaders    []string            `json:"stripHeaders,omitempty"`
	InjectHeader    *InjectHeaderConfig `json:"injectHeader,omitempty"`
	MTLS            *UpstreamMTLSConfig `json:"mtls,omitempty"`
	ForwardIdentity bool                `json:"forwardIdentity,omitempty"`
}

// InjectHeaderConfig injects a secret-backed header into upstream requests.
type InjectHeaderConfig struct {
	Header    string    `json:"header"`
	Prefix    string    `json:"prefix,omitempty"`
	SecretRef SecretRef `json:"secretRef"`
}

// UpstreamMTLSConfig presents a client certificate to the upstream.
type UpstreamMTLSConfig struct {
	CertRef SecretRef `json:"certRef"`
	KeyRef  SecretRef `json:"keyRef"`
}

// RouteLimits bounds resource usage on both consumer and untrusted upstream sides.
type RouteLimits struct {
	MaxConns              int            `json:"maxConns,omitempty"`
	DialTimeout           Duration       `json:"dialTimeout,omitempty"`
	IdleTimeout           Duration       `json:"idleTimeout,omitempty"`
	ResponseHeaderTimeout Duration       `json:"responseHeaderTimeout,omitempty"`
	ReadTimeout           Duration       `json:"readTimeout,omitempty"`
	RequestTimeout        Duration       `json:"requestTimeout,omitempty"`
	MaxHeaderBytes        int            `json:"maxHeaderBytes,omitempty"`
	MaxRequestBodyBytes   int64          `json:"maxRequestBodyBytes,omitempty"`
	RateLimit             *RateLimitSpec `json:"rateLimit,omitempty"`
}

// RateLimitSpec configures per-source-IP token-bucket rate limiting on L7 routes.
type RateLimitSpec struct {
	RequestsPerSecond float64 `json:"requestsPerSecond"`
	Burst             int     `json:"burst"`
}

// CellStatus reports observed state (primarily used by warden in Kubernetes).
type CellStatus struct {
	ObservedGeneration int64       `json:"observedGeneration,omitempty"`
	DeregisteredUID    string      `json:"deregisteredUID,omitempty"`
	Conditions         []Condition `json:"conditions,omitempty"`
	ExpiresAt          *time.Time  `json:"expiresAt,omitempty"`
	OverlayNodeName    string      `json:"overlayNodeName,omitempty"`
}

// Condition represents a Kubernetes-style status condition.
type Condition struct {
	Type               string    `json:"type"`
	Status             string    `json:"status"`
	Reason             string    `json:"reason,omitempty"`
	Message            string    `json:"message,omitempty"`
	LastTransitionTime time.Time `json:"lastTransitionTime,omitempty"`
}
