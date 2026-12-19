package ui

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/audit"
	"github.com/kclejeune/alcatraz/internal/auth"
	"github.com/kclejeune/alcatraz/internal/driver"
	"github.com/kclejeune/alcatraz/internal/metrics"
	"github.com/kclejeune/alcatraz/internal/proxy"
	"github.com/kclejeune/alcatraz/internal/secrets"
	"github.com/kclejeune/alcatraz/internal/source"
	"github.com/kclejeune/alcatraz/internal/tlsutil"
)

//go:embed all:dist
var uiAssets embed.FS

// ModeRank returns the numeric permission level for a declarative UIMode ceiling.
func ModeRank(mode v1alpha1.UIMode) int {
	switch mode {
	case v1alpha1.UIModeView:
		return 1
	case v1alpha1.UIModeToggle:
		return 2
	case v1alpha1.UIModeRoutes:
		return 3
	case v1alpha1.UIModeNetworks, v1alpha1.UIModeAdmin:
		return 4
	default:
		return 0
	}
}

// Server serves the opt-in embedded Admin UI and ceiling-gated JSON API.
type Server struct {
	generation     atomic.Uint64
	ready          func() bool
	deadline       *time.Time
	deadlineSource string
	applied        time.Time
	cfgMu          sync.RWMutex
	cfg            *v1alpha1.Cell
	uiCfg          *v1alpha1.UISpec
	drv            driver.Driver
	store          *Store
	auditor        *audit.Logger
	acl            *ACLEvaluator
	onReload       func() error
	probeStatus    func(routeName string) (reachable bool, ok bool, errMsg string)
	routeStats     func(routeName string) (metrics.RouteStats, bool)
	certInfo       func(routeName string) *tlsutil.CertInfo
	certReloader   *tlsutil.CertReloader
	oidcClients    map[string]*auth.OIDCClient
	logger         *slog.Logger
}

// SetOIDCClients registers the cell's reusable instance-level OIDC clients for spec.ui.auth.
func (s *Server) SetOIDCClients(clients map[string]*auth.OIDCClient) {
	s.cfgMu.Lock()
	s.oidcClients = clients
	s.cfgMu.Unlock()
}

// SetProbeStatus registers an optional callback returning upstream reachability probe results.
func (s *Server) SetProbeStatus(
	fn func(routeName string) (reachable bool, ok bool, errMsg string),
) {
	s.cfgMu.Lock()
	s.probeStatus = fn
	s.cfgMu.Unlock()
}

// SetRouteStats registers an optional callback returning live per-route traffic counters.
func (s *Server) SetRouteStats(fn func(routeName string) (metrics.RouteStats, bool)) {
	s.cfgMu.Lock()
	s.routeStats = fn
	s.cfgMu.Unlock()
}

// SetCertInfo registers an optional callback returning leaf TLS certificate metadata for a route.
func (s *Server) SetCertInfo(fn func(routeName string) *tlsutil.CertInfo) {
	s.cfgMu.Lock()
	s.certInfo = fn
	s.cfgMu.Unlock()
}

// UpdateConfig atomically swaps the declarative Cell config and ACL evaluator on SIGHUP reload.
func (s *Server) UpdateConfig(newCfg *v1alpha1.Cell) {
	if newCfg == nil {
		return
	}
	s.cfgMu.Lock()
	s.cfg = newCfg
	s.generation.Add(1)
	s.applied = time.Now().UTC()
	if newCfg.Spec.UI != nil {
		s.uiCfg = newCfg.Spec.UI
		s.acl = aclFor(newCfg.Spec.UI)
	}
	s.cfgMu.Unlock()
}

func aclFor(uiCfg *v1alpha1.UISpec) *ACLEvaluator {
	if uiCfg == nil {
		return NewACLEvaluator("", nil)
	}
	return NewACLEvaluator(uiCfg.Mode, uiCfg.ACLs)
}

func (s *Server) configSnapshot() (*v1alpha1.Cell, *v1alpha1.UISpec, *ACLEvaluator) {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg, s.uiCfg, s.acl
}

// NewServer constructs an Admin UI server.
func NewServer(
	cfg *v1alpha1.Cell,
	drv driver.Driver,
	store *Store,
	auditor *audit.Logger,
	onReload func() error,
	logger *slog.Logger,
) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		cfg:      cfg,
		uiCfg:    cfg.Spec.UI,
		drv:      drv,
		store:    store,
		auditor:  auditor,
		acl:      aclFor(cfg.Spec.UI),
		onReload: onReload,
		logger:   logger,
	}
}

// Handler returns the HTTP handler for the Admin UI (without listener/TLS wrapping).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /", SPAHandler())
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/routes", s.handleListRoutes)
	mux.HandleFunc("GET /api/peers", s.handleListPeers)
	mux.HandleFunc("GET /api/audit", s.handleAudit)
	mux.HandleFunc(
		"POST /api/routes/{name}/toggle",
		s.requireCeiling(v1alpha1.UIModeToggle, s.handleToggleRoute),
	)
	mux.HandleFunc(
		"DELETE /api/routes/{name}/toggle",
		s.requireCeiling(v1alpha1.UIModeToggle, s.handleReset),
	)
	mux.HandleFunc("POST /api/routes", s.requireCeiling(v1alpha1.UIModeRoutes, s.handleAddRoute))
	mux.HandleFunc(
		"PUT /api/routes/{name}",
		s.requireCeiling(v1alpha1.UIModeRoutes, s.handleUpdateRoute),
	)
	mux.HandleFunc(
		"DELETE /api/routes/{name}",
		s.requireCeiling(v1alpha1.UIModeRoutes, s.handleDeleteRoute),
	)
	mux.HandleFunc(
		"POST /api/cell/reload",
		s.requireCeiling(v1alpha1.UIModeNetworks, s.handleReload),
	)
	return WithSecurityHeaders(mux)
}

// Start binds and serves the opt-in Admin UI on its dedicated listener.
func (s *Server) Start(
	ctx context.Context,
	cellBindAddr string,
	stateDir string,
	resolver secrets.Resolver,
) (serve func() error, stop func(), err error) {
	addr := net.JoinHostPort(s.uiCfg.EffectiveAddress(cellBindAddr), strconv.Itoa(s.uiCfg.Port))
	var lc net.ListenConfig
	rawLn, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen ui %s: %w", addr, err)
	}
	ln, err := source.WrapListener(rawLn, s.uiCfg.Sources)
	if err != nil {
		_ = rawLn.Close()
		return nil, nil, fmt.Errorf("wrap ui listener: %w", err)
	}

	handler, inAuth, err := WrapInboundAuthWithOIDCClients(
		s.Handler(),
		s.uiCfg.Auth,
		s.oidcClients,
		resolver,
	)
	if err != nil {
		_ = ln.Close()
		return nil, nil, fmt.Errorf("init ui auth: %w", err)
	}
	srv := NewHTTPServer(handler)
	var acmeStop func()
	watchCtx, cancelWatch := context.WithCancel(ctx)
	if s.uiCfg.TLS != nil {
		if s.uiCfg.TLS.ACME != nil && s.uiCfg.TLS.ACME.Enabled {
			var tlsCfg *tls.Config
			tlsCfg, acmeStop, err = proxy.NewACMETLSConfig(s.uiCfg.TLS.ACME, stateDir)
			if err != nil {
				cancelWatch()
				_ = ln.Close()
				return nil, nil, fmt.Errorf("init ui acme tls: %w", err)
			}
			tlsCfg.MinVersion = tlsutil.ParseMinVersion(s.uiCfg.TLS.MinVersion)
			srv.TLSConfig = tlsCfg
		} else {
			srv.TLSConfig, s.certReloader, err = NewReloadingTLSConfig(
				watchCtx, resolver, s.uiCfg.TLS, s.logger,
			)
			if err != nil {
				cancelWatch()
				_ = ln.Close()
				return nil, nil, fmt.Errorf("init ui tls: %w", err)
			}
		}
		if inAuth != nil && inAuth.MTLSVerifier() != nil {
			inAuth.MTLSVerifier().ApplyToTLSConfig(srv.TLSConfig)
		}
	}

	s.logger.Info("admin UI listening", "addr", ln.Addr().String(), "mode", s.uiCfg.Mode)
	serve = func() error {
		if srv.TLSConfig != nil {
			return srv.ServeTLS(ln, "", "")
		}
		return srv.Serve(ln)
	}
	stop = func() {
		cancelWatch()
		if acmeStop != nil {
			acmeStop()
		}
		sCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(sCtx)
	}
	return serve, stop, nil
}

type mutationResponse struct {
	http.ResponseWriter
	status int
}

func (m *mutationResponse) WriteHeader(status int) {
	m.status = status
	m.ResponseWriter.WriteHeader(status)
}

func (s *Server) requireCeiling(minMode v1alpha1.UIMode, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		out := &mutationResponse{w, http.StatusOK}
		s.runMutation(out, r, minMode, next)
		generation := s.generation.Load()
		if out.status < 400 && r.Pattern != "POST /api/cell/reload" {
			s.cfgMu.Lock()
			s.applied = time.Now().UTC()
			s.cfgMu.Unlock()
			generation = s.generation.Add(1)
		}
		p, _ := auth.PrincipalFromContext(r.Context())
		cfg, _, _ := s.configSnapshot()
		s.auditor.Log(
			audit.Event{
				Cell:        cfg.Metadata.Name,
				Action:      r.Pattern,
				Generation:  generation,
				Route:       r.PathValue("name"),
				Source:      r.RemoteAddr,
				Identity:    p.User,
				Status:      out.status,
				CloseReason: "configuration",
			},
		)
	}
}

func (s *Server) runMutation(
	out http.ResponseWriter,
	r *http.Request,
	minMode v1alpha1.UIMode,
	next http.HandlerFunc,
) {
	if r.Header.Get("X-Alcatraz-UI") != "1" {
		http.Error(out, "missing X-Alcatraz-UI header", http.StatusForbidden)
		return
	}
	cfg, uiCfg, _ := s.configSnapshot()
	origin := ""
	if uiCfg != nil && uiCfg.Auth != nil {
		origin = uiCfg.PublicOrigin
		switch uiCfg.Auth.Mode {
		case v1alpha1.InboundAuthPassword:
			if pw := uiCfg.Auth.Password; pw != nil {
				origin = pw.PublicOrigin
			}
		case v1alpha1.InboundAuthOIDC:
			if o, err := cfg.Spec.ResolveOIDC(uiCfg.Auth.OIDC); err == nil && o != nil {
				origin = o.RedirectURL
			}
		}
	}
	if !auth.SameOrigin(r, origin) {
		http.Error(out, "cross-origin mutation rejected", http.StatusForbidden)
		return
	}
	if uiCfg == nil || ModeRank(uiCfg.Mode) < ModeRank(minMode) {
		var cur v1alpha1.UIMode
		if uiCfg != nil {
			cur = uiCfg.Mode
		}
		http.Error(
			out,
			fmt.Sprintf("action requires ui.mode >= %s (current: %s)", minMode, cur),
			http.StatusForbidden,
		)
		return
	}
	next(out, r)
}

var inlineScriptRe = regexp.MustCompile(`(?s)<script(?:\s[^>]*)?>(.*?)</script>`)

// computeSPACSP computes a strict Content-Security-Policy for the embedded SPA, replacing
// 'unsafe-inline' in script-src with exact SHA-256 hashes of any inline <script> blocks in
// index.html.
func computeSPACSP(sub fs.FS) string {
	scriptSrc := []string{"'self'"}
	if raw, err := fs.ReadFile(sub, "index.html"); err == nil {
		for _, m := range inlineScriptRe.FindAllSubmatch(raw, -1) {
			if len(m[1]) == 0 {
				continue // External script; covered by 'self'.
			}
			sum := sha256.Sum256(m[1])
			scriptSrc = append(scriptSrc, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")
		}
	}
	return "default-src 'self'; script-src " + strings.Join(scriptSrc, " ") +
		"; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; object-src 'none'; frame-ancestors 'none'"
}

// SPAHandler returns an http.Handler serving the embedded SvelteKit Admin UI SPA with strict
// security headers. Reused by both single-cell Admin UI and the multi-cell fleet dashboard.
func SPAHandler() http.Handler {
	sub, err := fs.Sub(uiAssets, "dist")
	if err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "ui assets unavailable", http.StatusInternalServerError)
		})
	}
	csp := computeSPACSP(sub)
	fileSrv := http.FileServer(http.FS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w.Header(), r)
		w.Header().Set("Content-Security-Policy", csp)
		clean := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if clean == "" || clean == "." {
			clean = "index.html"
		}
		if _, err := fs.Stat(sub, clean); err != nil {
			// Unknown API and asset paths 404; anything else falls back to the SPA entrypoint.
			if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/_app/") {
				http.NotFound(w, r)
				return
			}
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/"
			w.Header().Set("Cache-Control", "no-cache")
			fileSrv.ServeHTTP(w, r2)
			return
		}
		if clean == "index.html" {
			w.Header().Set("Cache-Control", "no-cache")
		}
		fileSrv.ServeHTTP(w, r)
	})
}

// SetRuntime is called before serving requests.
func (s *Server) SetRuntime(ready func() bool, deadline *time.Time, source string) {
	s.ready = ready
	s.deadline = deadline
	s.deadlineSource = source
	s.applied = time.Now().UTC()
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	cfg, uiCfg, acl := s.configSnapshot()
	provider := cfg.Spec.Overlay.Driver
	if !acl.CanViewProvider(p, provider) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.cfgMu.RLock()
	applied := s.applied
	s.cfgMu.RUnlock()
	var st driver.Status
	if s.drv != nil {
		st = s.drv.Status()
	}
	status := map[string]any{
		"cell":                              cfg.Metadata.Name,
		"generation":                        s.generation.Load(),
		"auditFailures":                     s.auditor.Failures(),
		"role":                              cfg.Spec.EffectiveRole(),
		"driver":                            provider,
		"uiMode":                            uiCfg.Mode,
		"up":                                st.Up && (s.ready == nil || s.ready()),
		"driverUp":                          st.Up,
		"expiresAt":                         s.deadline,
		"deadlineSource":                    s.deadlineSource,
		"lastApplied":                       applied,
		"lifecycle":                         cfg.Spec.Lifecycle.EffectiveMode(),
		"nodeName":                          st.NodeName,
		"peers":                             st.PeerCount,
		"user":                              p.User,
		"groups":                            p.Groups,
		"aclsEnabled":                       acl.Enabled(),
		"canCreateRoute":                    acl.CanCreateAnyRoute(p, provider),
		"canReload":                         acl.CanReload(p, provider),
		"allowUnauthenticatedDynamicRoutes": uiCfg.AllowUnauthenticatedDynamicRoutes,
	}
	if acl.CanCreateAnyRoute(p, provider) {
		names := append([]string{}, uiCfg.DynamicOIDCClients...)
		sort.Strings(names)
		status["oidcClients"] = names
		status["dynamicTrustedHeader"] = uiCfg.DynamicTrustedHeader
	}
	WriteJSON(w, http.StatusOK, status)
}

type routeSummary struct {
	Name             string                  `json:"name"`
	Protocol         string                  `json:"protocol"`
	Port             int                     `json:"port"`
	Upstream         string                  `json:"upstream"`
	Enabled          bool                    `json:"enabled"`
	Source           string                  `json:"source"` // "declarative" | "ui"
	AuthMode         string                  `json:"authMode,omitempty"`
	InheritedCIDRs   bool                    `json:"inheritedCidrs,omitempty"`
	SourceCIDRs      []string                `json:"sourceCidrs,omitempty"`
	Hosts            []string                `json:"hosts,omitempty"`
	Paths            []string                `json:"paths,omitempty"`
	StripPathPrefix  bool                    `json:"stripPathPrefix,omitempty"`
	SNI              []string                `json:"sni,omitempty"`
	TLS              bool                    `json:"tls,omitempty"`
	TLSMinVersion    string                  `json:"tlsMinVersion,omitempty"`
	ACME             bool                    `json:"acme,omitempty"`
	ForwardIdentity  bool                    `json:"forwardIdentity,omitempty"`
	DeploymentChange bool                    `json:"deploymentChange,omitempty"`
	DeclaredEnabled  bool                    `json:"declaredEnabled"`
	Overridden       bool                    `json:"overridden"`
	RatePolicy       *v1alpha1.RateLimitSpec `json:"ratePolicy,omitempty"`
	RateLimit        string                  `json:"rateLimit,omitempty"`
	CrowdSec         bool                    `json:"crowdsec,omitempty"`
	Reachable        *bool                   `json:"reachable,omitempty"`
	ProbeError       string                  `json:"probeError,omitempty"`
	Stats            *metrics.RouteStats     `json:"stats,omitempty"`
	TLSCert          *tlsutil.CertInfo       `json:"tlsCert,omitempty"`
	CanToggle        bool                    `json:"canToggle"`
	CanEdit          bool                    `json:"canEdit"`
	CanDelete        bool                    `json:"canDelete"`
}

func summarizeRoute(
	r v1alpha1.RouteSpec,
	cellSources *v1alpha1.SourcePolicy,
	enabled bool,
	origin string,
) routeSummary {
	sum := routeSummary{
		DeclaredEnabled: r.IsEnabled(), Overridden: r.IsEnabled() != enabled,
		Name:            r.Name,
		Protocol:        string(r.Listen.Protocol),
		Port:            r.Listen.Port,
		Upstream:        net.JoinHostPort(r.Upstream.Host, strconv.Itoa(r.Upstream.Port)),
		Enabled:         enabled,
		Source:          origin,
		AuthMode:        string(r.Auth.Inbound.Mode),
		Hosts:           r.Listen.Hosts,
		Paths:           r.Listen.Paths,
		StripPathPrefix: r.Listen.StripPathPrefix,
		SNI:             r.Listen.SNI,
		ForwardIdentity: r.Auth.Upstream != nil && r.Auth.Upstream.ForwardIdentity,
	}
	if sum.AuthMode == "" {
		sum.AuthMode = string(v1alpha1.InboundAuthNone)
	}
	if tlsCfg := r.Listen.TLS; tlsCfg != nil {
		sum.TLS = true
		sum.TLSMinVersion = tlsCfg.MinVersion
		sum.ACME = tlsCfg.ACME != nil && tlsCfg.ACME.Enabled
	}
	if r.Limits != nil && r.Limits.RateLimit != nil {
		sum.RatePolicy = r.Limits.RateLimit
		sum.RateLimit = fmt.Sprintf(
			"%g req/s (burst %d)",
			r.Limits.RateLimit.RequestsPerSecond,
			r.Limits.RateLimit.Burst,
		)
	}
	if eff := r.EffectiveSources(cellSources); eff != nil {
		sum.SourceCIDRs = eff.CIDRs
		sum.InheritedCIDRs = r.Sources == nil || len(r.Sources.CIDRs) == 0
		sum.CrowdSec = eff.CrowdSec != nil && eff.CrowdSec.Enabled
	}
	return sum
}

func (s *Server) handleListRoutes(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	s.cfgMu.RLock()
	cfg := s.cfg
	acl := s.acl
	probeFn := s.probeStatus
	statsFn := s.routeStats
	certFn := s.certInfo
	s.cfgMu.RUnlock()

	provider := cfg.Spec.Overlay.Driver
	if !acl.CanViewProvider(p, provider) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	snap := s.store.Snapshot()
	out := make([]routeSummary, 0, len(cfg.Spec.Routes)+len(snap.DynamicRoutes))
	add := func(rt v1alpha1.RouteSpec, origin string, mutable bool) {
		if !acl.CanAction(p, provider, rt.Name, v1alpha1.UIActionView) {
			return
		}
		enabled := rt.IsEnabled()
		if v, ok := snap.RouteToggles[rt.Name]; ok {
			enabled = v
		}
		sum := summarizeRoute(rt, cfg.Spec.Sources, enabled, origin)
		_, sum.Overridden = snap.RouteToggles[rt.Name]
		sum.DeploymentChange = enabled && (mutable || !rt.IsEnabled())
		sum.CanToggle = acl.CanAction(p, provider, rt.Name, v1alpha1.UIActionToggle)
		if mutable {
			sum.CanEdit = acl.CanAction(p, provider, rt.Name, v1alpha1.UIActionEdit)
			sum.CanDelete = acl.CanAction(p, provider, rt.Name, v1alpha1.UIActionDelete)
		}
		if sum.Enabled && probeFn != nil {
			if okUp, hasProbe, errMsg := probeFn(sum.Name); hasProbe {
				sum.Reachable = &okUp
				sum.ProbeError = errMsg
			}
		}
		if statsFn != nil {
			if st, ok := statsFn(sum.Name); ok {
				sum.Stats = &st
			}
		}
		if certFn != nil {
			sum.TLSCert = certFn(sum.Name)
		}
		out = append(out, sum)
	}
	for _, rt := range cfg.Spec.Routes {
		add(rt, "declarative", false)
	}
	for _, rt := range snap.DynamicRoutes {
		add(rt, "ui", true)
	}
	WriteJSON(w, http.StatusOK, map[string]any{"routes": out})
}

func (s *Server) handleListPeers(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	cfg, uiCfg, acl := s.configSnapshot()
	if !acl.CanCreateAnyRoute(p, cfg.Spec.Overlay.Driver) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var allowed []string
	if uiCfg != nil {
		allowed = uiCfg.AllowedUpstreams
	}
	noPeers := map[string]any{"peers": []driver.PeerInfo{}}
	lister, ok := s.drv.(driver.PeerLister)
	if !ok {
		WriteJSON(w, http.StatusOK, noPeers)
		return
	}
	peerCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	rawPeers, err := lister.Peers(peerCtx)
	if err != nil {
		s.logger.Warn("list overlay peers failed", "error", err)
		WriteJSON(w, http.StatusOK, noPeers)
		return
	}
	out := make([]driver.PeerInfo, 0, len(rawPeers))
	for _, peer := range rawPeers {
		if len(allowed) > 0 {
			var allowedIPs []string
			for _, ip := range peer.IPs {
				if ValidateAllowedUpstream(ip, allowed) == nil {
					allowedIPs = append(allowedIPs, ip)
				}
			}
			if len(allowedIPs) == 0 && ValidateAllowedUpstream(peer.Name, allowed) != nil {
				continue
			}
			peer.IPs = allowedIPs
		}
		peer.Target = peer.Name
		if len(peer.IPs) > 0 {
			peer.Target = peer.IPs[0]
		}
		out = append(out, peer)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	WriteJSON(w, http.StatusOK, map[string]any{"peers": out})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	cfg, _, acl := s.configSnapshot()
	provider := cfg.Spec.Overlay.Driver
	if !acl.CanViewProvider(p, provider) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	q := r.URL.Query()
	filterRoute := strings.TrimSpace(q.Get("route"))
	filterSource := strings.ToLower(strings.TrimSpace(q.Get("source")))
	filterIdentity := strings.ToLower(strings.TrimSpace(q.Get("identity")))
	filterStatus := strings.TrimSpace(q.Get("status"))
	filterQuery := strings.ToLower(strings.TrimSpace(q.Get("q")))

	var events []audit.Event
	if s.auditor != nil {
		for _, ev := range s.auditor.Recent() {
			if !acl.CanAction(p, provider, ev.Route, v1alpha1.UIActionView) {
				continue
			}
			if filterRoute != "" && ev.Route != filterRoute {
				continue
			}
			if filterSource != "" && !strings.Contains(strings.ToLower(ev.Source), filterSource) {
				continue
			}
			if filterIdentity != "" &&
				!strings.Contains(strings.ToLower(ev.Identity), filterIdentity) {
				continue
			}
			if filterStatus != "" && strconv.Itoa(ev.Status) != filterStatus {
				continue
			}
			if filterQuery != "" {
				haystack := strings.ToLower(
					ev.Action + " " + ev.Route + " " + ev.Source + " " + ev.Identity + " " + ev.CloseReason + " " +
						strconv.Itoa(
							ev.Status,
						),
				)
				if !strings.Contains(haystack, filterQuery) {
					continue
				}
			}
			ev.Path = ""
			events = append(events, ev)
		}
	}
	WriteJSON(w, http.StatusOK, map[string]any{"events": events})
}

// httpError is returned from store mutation callbacks (which run under the store's mutation
// lock) to carry the HTTP status and client-facing message back to the handler.
type httpError struct {
	code int
	msg  string
}

func (e *httpError) Error() string { return e.msg }

var errForbiddenByACL = &httpError{http.StatusForbidden, "forbidden by ui acl"}

// writeMutationError maps a store mutation error to an HTTP response. Errors raised by the
// in-lock callbacks carry their own status; anything else is an apply/persist failure.
func writeMutationError(w http.ResponseWriter, err error, failMsg string) {
	var he *httpError
	switch {
	case errors.As(err, &he):
		http.Error(w, he.msg, he.code)
	case errors.Is(err, ErrRouteExists):
		http.Error(w, err.Error(), http.StatusConflict)
	case errors.Is(err, ErrRouteNotFound):
		http.Error(w, err.Error(), http.StatusNotFound)
	default:
		http.Error(w, failMsg, http.StatusInternalServerError)
	}
}

func (s *Server) handleReset(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	name := r.PathValue("name")
	err := s.store.ResetToggle(name, func() error {
		cfg, _, acl := s.configSnapshot()
		if !acl.CanAction(p, cfg.Spec.Overlay.Driver, name, v1alpha1.UIActionToggle) {
			return errForbiddenByACL
		}
		if indexRoute(cfg.Spec.Routes, name) < 0 &&
			indexRoute(s.store.Snapshot().DynamicRoutes, name) < 0 {
			return ErrRouteNotFound
		}
		return nil
	})
	if err != nil {
		writeMutationError(w, err, "reset failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleToggleRoute(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	name := r.PathValue("name")
	next, err := s.store.ToggleRouteValidated(name, func(snap State) (bool, error) {
		cfg, _, acl := s.configSnapshot()
		if !acl.CanAction(p, cfg.Spec.Overlay.Driver, name, v1alpha1.UIActionToggle) {
			return false, errForbiddenByACL
		}
		for _, route := range cfg.Spec.Routes {
			if route.Name == name {
				return route.IsEnabled(), nil
			}
		}
		if i := indexRoute(snap.DynamicRoutes, name); i >= 0 {
			return snap.DynamicRoutes[i].IsEnabled(), nil
		}
		return false, &httpError{http.StatusNotFound, "route not found"}
	})
	if err != nil {
		writeMutationError(w, err, "persist toggle failed")
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"route": name, "enabled": next})
}

// decodeRoutePayload strictly decodes a single size-limited RouteSpec JSON document.
func decodeRoutePayload(r *http.Request) (v1alpha1.RouteSpec, error) {
	var route v1alpha1.RouteSpec
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&route); err != nil {
		return route, fmt.Errorf("invalid route payload: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return route, errors.New("invalid route payload: trailing data")
	}
	return route, nil
}

// authorizeRouteWrite re-reads the live config/ACL snapshot and checks that p may write the
// dynamic route name pointing at upstreamHost. It must be called under the store mutation lock so
// a concurrent SIGHUP reload that revokes edit permissions or tightens allowedUpstreams takes
// effect before the route can commit.
func (s *Server) authorizeRouteWrite(
	p auth.Principal,
	name, upstreamHost, declarativeConflictMsg string,
) (*v1alpha1.Cell, *ACLEvaluator, error) {
	cfg, uiCfg, acl := s.configSnapshot()
	if !acl.CanAction(p, cfg.Spec.Overlay.Driver, name, v1alpha1.UIActionEdit) {
		return nil, nil, errForbiddenByACL
	}
	if uiCfg != nil {
		if err := ValidateAllowedUpstream(upstreamHost, uiCfg.AllowedUpstreams); err != nil {
			return nil, nil, &httpError{http.StatusForbidden, err.Error()}
		}
	}
	for _, decl := range cfg.Spec.Routes {
		if decl.Name == name {
			return nil, nil, &httpError{http.StatusConflict, declarativeConflictMsg}
		}
	}
	return cfg, acl, nil
}

// validateRouteCandidate prevents a delegated editor from hijacking traffic from a route they
// cannot edit (by registering an overlapping host or wildcard on a shared listener port, either
// with candidate or, on update, by vacating prior) and validates the resulting cell config.
// others holds the remaining dynamic routes, excluding candidate/prior.
func validateRouteCandidate(
	p auth.Principal,
	cfg *v1alpha1.Cell,
	acl *ACLEvaluator,
	others []v1alpha1.RouteSpec,
	candidate v1alpha1.RouteSpec,
	prior *v1alpha1.RouteSpec,
) error {
	provider := cfg.Spec.Overlay.Driver
	cellAddr := ""
	if cfg.Spec.Listen != nil {
		cellAddr = cfg.Spec.Listen.Address
	}
	all := make([]v1alpha1.RouteSpec, 0, len(cfg.Spec.Routes)+len(others)+1)
	all = append(all, cfg.Spec.Routes...)
	all = append(all, others...)
	for _, other := range all {
		if acl.CanAction(p, provider, other.Name, v1alpha1.UIActionEdit) {
			continue
		}
		if routesShareListenerAndHost(cellAddr, candidate, other) ||
			(prior != nil && routesShareListenerAndHost(cellAddr, *prior, other)) {
			return &httpError{
				http.StatusForbidden,
				"cannot share host/port with a route outside your ACL scope",
			}
		}
	}

	if err := validateDynamicAuth(&cfg.Spec, candidate); err != nil {
		return &httpError{http.StatusForbidden, err.Error()}
	}
	cand := *cfg
	cand.Spec.Routes = append(all, candidate)
	if err := cand.Validate(); err != nil {
		// With ACLs enabled, validation details could leak routes outside the caller's scope.
		if acl.Enabled() {
			return &httpError{http.StatusBadRequest, "invalid or conflicting route configuration"}
		}
		return &httpError{http.StatusBadRequest, "invalid route: " + err.Error()}
	}
	return nil
}

func (s *Server) handleAddRoute(w http.ResponseWriter, r *http.Request) {
	route, err := decodeRoutePayload(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(route.Name) == "" {
		http.Error(w, "route name is required", http.StatusBadRequest)
		return
	}
	if err := ValidateDynamicRoutePolicy(route); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	p, _ := auth.PrincipalFromContext(r.Context())

	r.SetPathValue("name", route.Name)
	err = s.store.UpsertDynamicRouteValidated(route, func(existing []v1alpha1.RouteSpec) error {
		cfg, acl, err := s.authorizeRouteWrite(
			p, route.Name, route.Upstream.Host, "cannot overwrite declarative route",
		)
		if err != nil {
			return err
		}
		return validateRouteCandidate(p, cfg, acl, existing, route, nil)
	})
	if err != nil {
		writeMutationError(w, err, "apply dynamic route failed")
		return
	}
	WriteJSON(w, http.StatusCreated, map[string]any{"route": route.Name})
}

func (s *Server) handleUpdateRoute(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if strings.TrimSpace(name) == "" {
		http.Error(w, "route name is required", http.StatusBadRequest)
		return
	}
	incoming, err := decodeRoutePayload(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if incoming.Name == "" {
		incoming.Name = name
	}
	if incoming.Name != name {
		http.Error(w, "route name in payload must match URL path", http.StatusBadRequest)
		return
	}
	if err := ValidateDynamicRoutePolicy(incoming); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	p, _ := auth.PrincipalFromContext(r.Context())

	var (
		cfg *v1alpha1.Cell
		acl *ACLEvaluator
	)
	err = s.store.ReplaceDynamicRouteValidated(
		name,
		func() (err error) {
			// Authorize BEFORE the store checks route existence so hidden dynamic route names are
			// not leaked.
			cfg, acl, err = s.authorizeRouteWrite(
				p, name, incoming.Upstream.Host, "cannot edit declarative route",
			)
			return err
		},
		func(current v1alpha1.RouteSpec, others []v1alpha1.RouteSpec) (v1alpha1.RouteSpec, error) {
			merged := mergeRouteEdit(current, incoming)
			if err := validateRouteCandidate(p, cfg, acl, others, merged, &current); err != nil {
				return v1alpha1.RouteSpec{}, err
			}
			return merged, nil
		},
	)
	if err != nil {
		writeMutationError(w, err, "update dynamic route failed")
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"route": name})
}

// mergeRouteEdit applies the UI-editable fields of incoming onto the stored route so fields not
// exposed by the UI form (enabled state, inbound/upstream auth when omitted, TLS, listener
// address/HTTP3, and non-rate-limit limits) are never silently stripped on save.
func mergeRouteEdit(current, incoming v1alpha1.RouteSpec) v1alpha1.RouteSpec {
	merged := current
	if current.Limits != nil {
		limits := *current.Limits
		merged.Limits = &limits
	}
	merged.Listen.Port = incoming.Listen.Port
	merged.Listen.Protocol = incoming.Listen.Protocol
	merged.Listen.Hosts = incoming.Listen.Hosts
	merged.Listen.Paths = incoming.Listen.Paths
	merged.Listen.StripPathPrefix = incoming.Listen.StripPathPrefix
	merged.Listen.SNI = incoming.Listen.SNI
	merged.Upstream.Host = incoming.Upstream.Host
	merged.Upstream.Port = incoming.Upstream.Port
	if incoming.Sources != nil {
		if merged.Sources != nil {
			sources := *merged.Sources
			sources.CIDRs = incoming.Sources.CIDRs
			merged.Sources = &sources
		} else {
			merged.Sources = incoming.Sources
		}
		if len(merged.Sources.CIDRs) == 0 && merged.Sources.ProxyProtocol == nil &&
			merged.Sources.CrowdSec == nil {
			merged.Sources = nil
		}
	}
	if incoming.Auth.Inbound.Mode != "" {
		merged.Auth.Inbound = incoming.Auth.Inbound
	}
	if incoming.Auth.Upstream != nil {
		merged.Auth.Upstream = incoming.Auth.Upstream
	}
	if incoming.Limits != nil && incoming.Limits.RateLimit != nil {
		if merged.Limits == nil {
			merged.Limits = &v1alpha1.RouteLimits{}
		}
		merged.Limits.RateLimit = incoming.Limits.RateLimit
	} else if incoming.Limits != nil && merged.Limits != nil {
		merged.Limits.RateLimit = nil
	}
	// Always preserve stored Enabled state; toggling requires the separate toggle action.
	merged.Enabled = current.Enabled
	return merged
}

func routesShareListenerAndHost(
	cellAddr string,
	a, b v1alpha1.RouteSpec,
) bool {
	if a.Listen.Port != b.Listen.Port ||
		a.EffectiveAddress(cellAddr) != b.EffectiveAddress(cellAddr) {
		return false
	}
	if len(a.Listen.Hosts) == 0 || len(b.Listen.Hosts) == 0 {
		return true
	}
	for _, ha := range a.Listen.Hosts {
		ca := canonicalHost(ha)
		for _, hb := range b.Listen.Hosts {
			if ca == canonicalHost(hb) {
				return true
			}
		}
	}
	return false
}

func canonicalHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimSuffix(h, ".")
}

func (s *Server) handleDeleteRoute(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	name := r.PathValue("name")
	deleted, err := s.store.DeleteDynamicRouteValidated(name, func() error {
		cfg, _, acl := s.configSnapshot()
		if !acl.CanAction(p, cfg.Spec.Overlay.Driver, name, v1alpha1.UIActionDelete) {
			return errForbiddenByACL
		}
		for _, decl := range cfg.Spec.Routes {
			if decl.Name == name {
				return &httpError{
					http.StatusConflict,
					"cannot delete declarative route (toggle instead)",
				}
			}
		}
		return nil
	})
	if err != nil {
		writeMutationError(w, err, "delete failed")
		return
	}
	if !deleted {
		http.Error(w, "route not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ErrCertificateRefresh signals that the manifest was committed before refresh failed.
var ErrCertificateRefresh = errors.New("manifest applied, certificate refresh failed")

var (
	ErrTLSOnlyRefresh   = errors.New("certificate refresh failed")
	ErrManifestRejected = errors.New("manifest rejected")
	ErrRestartRequired  = errors.New("restart required")
)

func (s *Server) Generation() uint64 { return s.generation.Load() }

// RecordTLSRefresh records a successful certificates-only reload.
func (s *Server) RecordTLSRefresh() {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	s.applied = time.Now().UTC()
	s.generation.Add(1)
}

func (s *Server) RefreshCertificate() error {
	if s.certReloader != nil {
		return s.certReloader.Reload()
	}
	return nil
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	cfg, _, acl := s.configSnapshot()
	if !acl.CanReload(p, cfg.Spec.Overlay.Driver) {
		http.Error(w, "forbidden by ui acl", http.StatusForbidden)
		return
	}
	var err error
	if s.onReload != nil {
		// The runner serializes both route and UI certificate refreshes.
		err = s.onReload()
	} else if certErr := s.RefreshCertificate(); certErr != nil {
		err = errors.Join(ErrTLSOnlyRefresh, certErr)
	} else {
		s.RecordTLSRefresh()
	}
	if err != nil {
		s.logger.Warn("cell reload failed", "error", err)
		switch {
		case errors.Is(err, ErrCertificateRefresh):
			http.Error(w, ErrCertificateRefresh.Error(), http.StatusInternalServerError)
		case errors.Is(err, ErrTLSOnlyRefresh):
			http.Error(w, ErrTLSOnlyRefresh.Error(), http.StatusInternalServerError)
		case errors.Is(err, ErrRestartRequired):
			http.Error(w, err.Error(), http.StatusConflict)
		case errors.Is(err, ErrManifestRejected):
			http.Error(w, ErrManifestRejected.Error(), http.StatusBadRequest)
		default:
			http.Error(w, "reload failed, check cell logs", http.StatusInternalServerError)
		}
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"reloaded": true})
}
