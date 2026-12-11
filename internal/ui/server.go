package ui

import (
	"context"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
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
	case v1alpha1.UIModeToggle:
		return 1
	case v1alpha1.UIModeRoutes:
		return 2
	case v1alpha1.UIModeNetworks:
		return 3
	case v1alpha1.UIModeAdmin:
		return 4
	default:
		return 0
	}
}

// Server serves the opt-in embedded Admin UI and ceiling-gated JSON API.
type Server struct {
	cfgMu        sync.RWMutex
	cfg          *v1alpha1.Cell
	uiCfg        *v1alpha1.UISpec
	drv          driver.Driver
	store        *Store
	auditor      *audit.Logger
	acl          *ACLEvaluator
	onReload     func() error
	probeStatus  func(routeName string) (reachable bool, ok bool, errMsg string)
	routeStats   func(routeName string) (metrics.RouteStats, bool)
	certInfo     func(routeName string) *tlsutil.CertInfo
	certReloader *tlsutil.CertReloader
	logger       *slog.Logger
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
	var mode v1alpha1.UIMode
	var acls []v1alpha1.UIACLRule
	if newCfg.Spec.UI != nil {
		mode = newCfg.Spec.UI.Mode
		acls = newCfg.Spec.UI.ACLs
	}
	s.cfgMu.Lock()
	s.cfg = newCfg
	if newCfg.Spec.UI != nil {
		s.uiCfg = newCfg.Spec.UI
		s.acl = NewACLEvaluator(mode, acls)
	}
	s.cfgMu.Unlock()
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
	var mode v1alpha1.UIMode
	var acls []v1alpha1.UIACLRule
	if cfg.Spec.UI != nil {
		mode = cfg.Spec.UI.Mode
		acls = cfg.Spec.UI.ACLs
	}
	return &Server{
		cfg:      cfg,
		uiCfg:    cfg.Spec.UI,
		drv:      drv,
		store:    store,
		auditor:  auditor,
		acl:      NewACLEvaluator(mode, acls),
		onReload: onReload,
		logger:   logger,
	}
}

// Handler returns the HTTP handler for the Admin UI (without listener/TLS wrapping).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /", s.spaHandler())
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/routes", s.handleListRoutes)
	mux.HandleFunc("GET /api/peers", s.handleListPeers)
	mux.HandleFunc("GET /api/audit", s.handleAudit)
	mux.HandleFunc(
		"POST /api/routes/{name}/toggle",
		s.requireCeiling(v1alpha1.UIModeToggle, s.handleToggleRoute),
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
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		mux.ServeHTTP(w, r)
	})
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

	var inAuth auth.InboundAuthenticator
	handler := s.Handler()
	if s.uiCfg.Auth != nil && s.uiCfg.Auth.Mode != v1alpha1.InboundAuthNone {
		switch s.uiCfg.Auth.Mode {
		case v1alpha1.InboundAuthOIDC:
			oidcAuth, err := auth.NewOIDCAuthenticator(s.uiCfg.Auth.OIDC, resolver, nil)
			if err != nil {
				_ = ln.Close()
				return nil, nil, fmt.Errorf("init ui oidc auth: %w", err)
			}
			handler = oidcAuth.Middleware(handler)
		case v1alpha1.InboundAuthPassword:
			pwdAuth, err := auth.NewPasswordAuthenticator(s.uiCfg.Auth.Password, resolver)
			if err != nil {
				_ = ln.Close()
				return nil, nil, fmt.Errorf("init ui password auth: %w", err)
			}
			handler = pwdAuth.Middleware(handler)
		default:
			inAuth, err = auth.NewInbound(*s.uiCfg.Auth, resolver)
			if err != nil {
				_ = ln.Close()
				return nil, nil, fmt.Errorf("init ui auth: %w", err)
			}
			base := handler
			handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var principal auth.Principal
				var authErr error
				if pa, ok := inAuth.(auth.PrincipalAuthenticator); ok {
					principal, _, authErr = pa.AuthenticatePrincipal(r)
				} else {
					var ident string
					ident, _, authErr = inAuth.Authenticate(r)
					principal = auth.Principal{User: ident}
				}
				if authErr != nil {
					if br, ok := inAuth.(auth.BasicRealmProvider); ok {
						w.Header().
							Set("WWW-Authenticate", fmt.Sprintf(`Basic realm=%q`, br.BasicRealm()))
					}
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				ctx := auth.WithPrincipal(r.Context(), principal)
				base.ServeHTTP(w, r.WithContext(ctx))
			})
		}
	}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
	}
	var acmeStop func()
	watchCtx, cancelWatch := context.WithCancel(ctx)
	if s.uiCfg.TLS != nil {
		minVer := tlsutil.ParseMinVersion(s.uiCfg.TLS.MinVersion)
		if s.uiCfg.TLS.ACME != nil && s.uiCfg.TLS.ACME.Enabled {
			var tlsCfg *tls.Config
			tlsCfg, acmeStop, err = proxy.NewACMETLSConfig(s.uiCfg.TLS.ACME, stateDir)
			if err != nil {
				cancelWatch()
				_ = ln.Close()
				return nil, nil, fmt.Errorf("init ui acme tls: %w", err)
			}
			tlsCfg.MinVersion = minVer
			srv.TLSConfig = tlsCfg
		} else {
			certLoader, err := tlsutil.NewCertReloader(
				resolver,
				s.uiCfg.TLS.CertRef,
				s.uiCfg.TLS.KeyRef,
				s.logger,
			)
			if err != nil {
				cancelWatch()
				_ = ln.Close()
				return nil, nil, fmt.Errorf("init ui tls: %w", err)
			}
			s.certReloader = certLoader
			go certLoader.Watch(watchCtx)
			srv.TLSConfig = &tls.Config{
				MinVersion:     minVer,
				GetCertificate: certLoader.GetCertificate,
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

func (s *Server) requireCeiling(minMode v1alpha1.UIMode, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Alcatraz-UI") != "1" {
			http.Error(w, "missing X-Alcatraz-UI header", http.StatusForbidden)
			return
		}
		_, uiCfg, _ := s.configSnapshot()
		if uiCfg == nil || ModeRank(uiCfg.Mode) < ModeRank(minMode) {
			var cur v1alpha1.UIMode
			if uiCfg != nil {
				cur = uiCfg.Mode
			}
			http.Error(
				w,
				fmt.Sprintf("action requires ui.mode >= %s (current: %s)", minMode, cur),
				http.StatusForbidden,
			)
			return
		}
		next(w, r)
	}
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
	fileSrv := http.FileServer(http.FS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set(
			"Content-Security-Policy",
			"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'",
		)
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/_app/") {
			if _, err := fs.Stat(sub, strings.TrimPrefix(path.Clean(r.URL.Path), "/")); err != nil {
				http.NotFound(w, r)
				return
			}
		}
		clean := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if clean == "" || clean == "." {
			clean = "index.html"
		}
		if _, err := fs.Stat(sub, clean); err != nil {
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/"
			fileSrv.ServeHTTP(w, r2)
			return
		}
		fileSrv.ServeHTTP(w, r)
	})
}

func (s *Server) spaHandler() http.Handler {
	return SPAHandler()
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	cfg, uiCfg, acl := s.configSnapshot()
	provider := cfg.Spec.Overlay.Driver
	if !acl.CanViewProvider(p, provider) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var st driver.Status
	if s.drv != nil {
		st = s.drv.Status()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cell":           cfg.Metadata.Name,
		"role":           cfg.Spec.EffectiveRole(),
		"driver":         provider,
		"uiMode":         uiCfg.Mode,
		"up":             st.Up,
		"nodeName":       st.NodeName,
		"peers":          st.PeerCount,
		"user":           p.User,
		"groups":         p.Groups,
		"aclsEnabled":    acl.Enabled(),
		"canCreateRoute": acl.CanCreateAnyRoute(p, provider),
		"canReload":      acl.CanReload(p, provider),
	})
}

type routeSummary struct {
	Name            string              `json:"name"`
	Protocol        string              `json:"protocol"`
	Port            int                 `json:"port"`
	Upstream        string              `json:"upstream"`
	Enabled         bool                `json:"enabled"`
	Source          string              `json:"source"` // "declarative" | "ui"
	AuthMode        string              `json:"authMode,omitempty"`
	SourceCIDRs     []string            `json:"sourceCidrs,omitempty"`
	Hosts           []string            `json:"hosts,omitempty"`
	Paths           []string            `json:"paths,omitempty"`
	StripPathPrefix bool                `json:"stripPathPrefix,omitempty"`
	SNI             []string            `json:"sni,omitempty"`
	TLS             bool                `json:"tls,omitempty"`
	TLSMinVersion   string              `json:"tlsMinVersion,omitempty"`
	ACME            bool                `json:"acme,omitempty"`
	ForwardIdentity bool                `json:"forwardIdentity,omitempty"`
	RateLimit       string              `json:"rateLimit,omitempty"`
	CrowdSec        bool                `json:"crowdsec,omitempty"`
	Reachable       *bool               `json:"reachable,omitempty"`
	ProbeError      string              `json:"probeError,omitempty"`
	Stats           *metrics.RouteStats `json:"stats,omitempty"`
	TLSCert         *tlsutil.CertInfo   `json:"tlsCert,omitempty"`
	CanToggle       bool                `json:"canToggle"`
	CanEdit         bool                `json:"canEdit"`
	CanDelete       bool                `json:"canDelete"`
}

func summarizeRoute(
	r v1alpha1.RouteSpec,
	cellSources *v1alpha1.SourcePolicy,
	enabled bool,
	origin string,
	canToggle bool,
	canEdit bool,
	canDelete bool,
) routeSummary {
	authMode := string(r.Auth.Inbound.Mode)
	if authMode == "" {
		authMode = string(v1alpha1.InboundAuthNone)
	}
	hasTLS := r.Listen.TLS != nil
	hasACME := r.Listen.TLS != nil && r.Listen.TLS.ACME != nil && r.Listen.TLS.ACME.Enabled
	tlsMinVer := ""
	if r.Listen.TLS != nil {
		tlsMinVer = r.Listen.TLS.MinVersion
	}
	fwdIdent := r.Auth.Upstream != nil && r.Auth.Upstream.ForwardIdentity
	rateStr := ""
	if r.Limits != nil && r.Limits.RateLimit != nil {
		rateStr = fmt.Sprintf(
			"%.0f req/s (burst %d)",
			r.Limits.RateLimit.RequestsPerSecond,
			r.Limits.RateLimit.Burst,
		)
	}
	var cidrs []string
	var hasCrowdSec bool
	if eff := r.EffectiveSources(cellSources); eff != nil {
		cidrs = eff.CIDRs
		hasCrowdSec = eff.CrowdSec != nil && eff.CrowdSec.Enabled
	}
	return routeSummary{
		Name:            r.Name,
		Protocol:        string(r.Listen.Protocol),
		Port:            r.Listen.Port,
		Upstream:        net.JoinHostPort(r.Upstream.Host, strconv.Itoa(r.Upstream.Port)),
		Enabled:         enabled,
		Source:          origin,
		AuthMode:        authMode,
		SourceCIDRs:     cidrs,
		Hosts:           r.Listen.Hosts,
		Paths:           r.Listen.Paths,
		StripPathPrefix: r.Listen.StripPathPrefix,
		SNI:             r.Listen.SNI,
		TLS:             hasTLS,
		TLSMinVersion:   tlsMinVer,
		ACME:            hasACME,
		ForwardIdentity: fwdIdent,
		RateLimit:       rateStr,
		CrowdSec:        hasCrowdSec,
		CanToggle:       canToggle,
		CanEdit:         canEdit,
		CanDelete:       canDelete,
	}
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
	attachLive := func(sum *routeSummary) {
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
	}
	out := make([]routeSummary, 0, len(cfg.Spec.Routes)+len(snap.DynamicRoutes))
	for _, rt := range cfg.Spec.Routes {
		if !acl.CanAction(p, provider, rt.Name, v1alpha1.UIActionView) {
			continue
		}
		enabled := rt.IsEnabled()
		if v, ok := snap.RouteToggles[rt.Name]; ok {
			enabled = v
		}
		canToggle := acl.CanAction(p, provider, rt.Name, v1alpha1.UIActionToggle)
		sum := summarizeRoute(rt, cfg.Spec.Sources, enabled, "declarative", canToggle, false, false)
		attachLive(&sum)
		out = append(out, sum)
	}
	for _, rt := range snap.DynamicRoutes {
		if !acl.CanAction(p, provider, rt.Name, v1alpha1.UIActionView) {
			continue
		}
		enabled := rt.IsEnabled()
		if v, ok := snap.RouteToggles[rt.Name]; ok {
			enabled = v
		}
		canToggle := acl.CanAction(p, provider, rt.Name, v1alpha1.UIActionToggle)
		canEdit := acl.CanAction(p, provider, rt.Name, v1alpha1.UIActionEdit)
		canDelete := acl.CanAction(p, provider, rt.Name, v1alpha1.UIActionDelete)
		sum := summarizeRoute(rt, cfg.Spec.Sources, enabled, "ui", canToggle, canEdit, canDelete)
		attachLive(&sum)
		out = append(out, sum)
	}
	writeJSON(w, http.StatusOK, map[string]any{"routes": out})
}

func (s *Server) handleListPeers(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	cfg, uiCfg, acl := s.configSnapshot()
	provider := cfg.Spec.Overlay.Driver
	if !acl.CanCreateAnyRoute(p, provider) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var allowed []string
	if uiCfg != nil {
		allowed = uiCfg.AllowedUpstreams
	}
	lister, ok := s.drv.(driver.PeerLister)
	if !ok || s.drv == nil {
		writeJSON(w, http.StatusOK, map[string]any{"peers": []driver.PeerInfo{}})
		return
	}
	peerCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	rawPeers, err := lister.Peers(peerCtx)
	if err != nil {
		s.logger.Warn("list overlay peers failed", "error", err)
		writeJSON(w, http.StatusOK, map[string]any{"peers": []driver.PeerInfo{}})
		return
	}
	out := make([]driver.PeerInfo, 0, len(rawPeers))
	for _, peer := range rawPeers {
		if len(allowed) > 0 {
			nameOK := ValidateAllowedUpstream(peer.Name, allowed) == nil
			var allowedIPs []string
			for _, ip := range peer.IPs {
				if ValidateAllowedUpstream(ip, allowed) == nil {
					allowedIPs = append(allowedIPs, ip)
				}
			}
			if !nameOK && len(allowedIPs) == 0 {
				continue
			}
			peer.IPs = allowedIPs
			if len(allowedIPs) > 0 {
				peer.Target = allowedIPs[0]
			} else {
				peer.Target = peer.Name
			}
		} else {
			if len(peer.IPs) > 0 {
				peer.Target = peer.IPs[0]
			} else {
				peer.Target = peer.Name
			}
		}
		out = append(out, peer)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	writeJSON(w, http.StatusOK, map[string]any{"peers": out})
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
					ev.Route + " " + ev.Source + " " + ev.Identity + " " + ev.CloseReason + " " +
						strconv.Itoa(ev.Status),
				)
				if !strings.Contains(haystack, filterQuery) {
					continue
				}
			}
			ev.Path = ""
			events = append(events, ev)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) handleToggleRoute(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	name := r.PathValue("name")
	var forbiddenErr error
	var notFoundErr error
	next, err := s.store.ToggleRouteValidated(name, func(snap State) (bool, error) {
		cfg, _, acl := s.configSnapshot()
		if !acl.CanAction(p, cfg.Spec.Overlay.Driver, name, v1alpha1.UIActionToggle) {
			forbiddenErr = errors.New("forbidden by ui acl")
			return false, forbiddenErr
		}
		for _, route := range cfg.Spec.Routes {
			if route.Name == name {
				return route.IsEnabled(), nil
			}
		}
		for _, route := range snap.DynamicRoutes {
			if route.Name == name {
				return route.IsEnabled(), nil
			}
		}
		notFoundErr = errors.New("route not found")
		return false, notFoundErr
	})
	if forbiddenErr != nil {
		http.Error(w, forbiddenErr.Error(), http.StatusForbidden)
		return
	}
	if notFoundErr != nil {
		http.Error(w, notFoundErr.Error(), http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "persist toggle failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"route": name, "enabled": next})
}

func (s *Server) handleAddRoute(w http.ResponseWriter, r *http.Request) {
	var route v1alpha1.RouteSpec
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&route); err != nil {
		http.Error(w, "invalid route payload: "+err.Error(), http.StatusBadRequest)
		return
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		http.Error(w, "invalid route payload: trailing data", http.StatusBadRequest)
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

	var forbiddenErr error
	var conflictErr error
	var validationErr error
	var aclEnabled bool
	err := s.store.UpsertDynamicRouteValidated(route, func(existing []v1alpha1.RouteSpec) error {
		// Re-read the live config/ACL snapshot under the store mutation lock so a concurrent
		// SIGHUP reload that revokes edit permissions or tightens allowedUpstreams takes effect
		// before this route can commit.
		cfg, uiCfg, acl := s.configSnapshot()
		aclEnabled = acl.Enabled()
		provider := cfg.Spec.Overlay.Driver
		if !acl.CanAction(p, provider, route.Name, v1alpha1.UIActionEdit) {
			forbiddenErr = errors.New("forbidden by ui acl")
			return forbiddenErr
		}
		if uiCfg != nil && len(uiCfg.AllowedUpstreams) > 0 {
			if err := ValidateAllowedUpstream(
				route.Upstream.Host,
				uiCfg.AllowedUpstreams,
			); err != nil {
				forbiddenErr = err
				return forbiddenErr
			}
		}
		for _, decl := range cfg.Spec.Routes {
			if decl.Name == route.Name {
				conflictErr = errors.New("cannot overwrite declarative route")
				return conflictErr
			}
		}

		allExisting := make([]v1alpha1.RouteSpec, 0, len(cfg.Spec.Routes)+len(existing))
		allExisting = append(allExisting, cfg.Spec.Routes...)
		allExisting = append(allExisting, existing...)

		// Prevent a delegated editor from hijacking traffic from a route they cannot edit
		// by registering an overlapping host or wildcard on a shared listener port.
		cellAddr := ""
		if cfg.Spec.Listen != nil {
			cellAddr = cfg.Spec.Listen.Address
		}
		for _, other := range allExisting {
			if !acl.CanAction(p, provider, other.Name, v1alpha1.UIActionEdit) &&
				routesShareListenerAndHost(cellAddr, route, other) {
				forbiddenErr = errors.New(
					"cannot share host/port with a route outside your ACL scope",
				)
				return forbiddenErr
			}
		}

		cand := *cfg
		cand.Spec.Routes = make([]v1alpha1.RouteSpec, 0, len(allExisting)+1)
		cand.Spec.Routes = append(cand.Spec.Routes, allExisting...)
		cand.Spec.Routes = append(cand.Spec.Routes, route)
		if err := cand.Validate(); err != nil {
			validationErr = err
			return err
		}
		return nil
	})
	if errors.Is(err, ErrRouteExists) {
		http.Error(w, "dynamic route already exists", http.StatusConflict)
		return
	}
	if conflictErr != nil {
		http.Error(w, conflictErr.Error(), http.StatusConflict)
		return
	}
	if forbiddenErr != nil {
		http.Error(w, forbiddenErr.Error(), http.StatusForbidden)
		return
	}
	if validationErr != nil {
		if aclEnabled {
			http.Error(w, "invalid or conflicting route configuration", http.StatusBadRequest)
			return
		}
		http.Error(w, "invalid route: "+validationErr.Error(), http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, "apply dynamic route failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"route": route.Name})
}

func (s *Server) handleUpdateRoute(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if strings.TrimSpace(name) == "" {
		http.Error(w, "route name is required", http.StatusBadRequest)
		return
	}
	var incoming v1alpha1.RouteSpec
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&incoming); err != nil {
		http.Error(w, "invalid route payload: "+err.Error(), http.StatusBadRequest)
		return
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		http.Error(w, "invalid route payload: trailing data", http.StatusBadRequest)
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

	var forbiddenErr error
	var conflictErr error
	var validationErr error
	var aclEnabled bool
	err := s.store.ReplaceDynamicRouteValidated(
		name,
		func() error {
			// Authorize BEFORE checking route existence so hidden dynamic route names are not
			// leaked.
			cfg, uiCfg, acl := s.configSnapshot()
			aclEnabled = acl.Enabled()
			provider := cfg.Spec.Overlay.Driver
			if !acl.CanAction(p, provider, name, v1alpha1.UIActionEdit) {
				forbiddenErr = errors.New("forbidden by ui acl")
				return forbiddenErr
			}
			if uiCfg != nil && len(uiCfg.AllowedUpstreams) > 0 {
				if err := ValidateAllowedUpstream(
					incoming.Upstream.Host,
					uiCfg.AllowedUpstreams,
				); err != nil {
					forbiddenErr = err
					return forbiddenErr
				}
			}
			for _, decl := range cfg.Spec.Routes {
				if decl.Name == name {
					conflictErr = errors.New("cannot edit declarative route")
					return conflictErr
				}
			}
			return nil
		},
		func(current v1alpha1.RouteSpec, others []v1alpha1.RouteSpec) (v1alpha1.RouteSpec, error) {
			cfg, _, acl := s.configSnapshot()
			provider := cfg.Spec.Overlay.Driver

			// Merge editable fields onto the stored route so fields not exposed by the UI form
			// (enabled state, inbound/upstream auth when omitted, TLS, listener address/HTTP3,
			// and non-rate-limit limits) are never silently stripped on save.
			merged := current
			merged.Listen.Port = incoming.Listen.Port
			merged.Listen.Protocol = incoming.Listen.Protocol
			merged.Listen.Hosts = incoming.Listen.Hosts
			merged.Listen.Paths = incoming.Listen.Paths
			merged.Listen.StripPathPrefix = incoming.Listen.StripPathPrefix
			merged.Listen.SNI = incoming.Listen.SNI
			merged.Upstream.Host = incoming.Upstream.Host
			merged.Upstream.Port = incoming.Upstream.Port
			if incoming.Sources != nil {
				merged.Sources = incoming.Sources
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
			} else if merged.Limits != nil {
				merged.Limits.RateLimit = nil
			}
			// Always preserve stored Enabled state; toggling requires the separate toggle action.
			merged.Enabled = current.Enabled

			allExisting := make([]v1alpha1.RouteSpec, 0, len(cfg.Spec.Routes)+len(others))
			allExisting = append(allExisting, cfg.Spec.Routes...)
			allExisting = append(allExisting, others...)

			cellAddr := ""
			if cfg.Spec.Listen != nil {
				cellAddr = cfg.Spec.Listen.Address
			}
			for _, other := range allExisting {
				if !acl.CanAction(p, provider, other.Name, v1alpha1.UIActionEdit) &&
					(routesShareListenerAndHost(cellAddr, merged, other) ||
						routesShareListenerAndHost(cellAddr, current, other)) {
					forbiddenErr = errors.New(
						"cannot share host/port with a route outside your ACL scope",
					)
					return v1alpha1.RouteSpec{}, forbiddenErr
				}
			}

			cand := *cfg
			cand.Spec.Routes = make([]v1alpha1.RouteSpec, 0, len(allExisting)+1)
			cand.Spec.Routes = append(cand.Spec.Routes, allExisting...)
			cand.Spec.Routes = append(cand.Spec.Routes, merged)
			if err := cand.Validate(); err != nil {
				validationErr = err
				return v1alpha1.RouteSpec{}, err
			}
			return merged, nil
		},
	)
	if errors.Is(err, ErrRouteNotFound) {
		http.Error(w, "dynamic route not found", http.StatusNotFound)
		return
	}
	if conflictErr != nil {
		http.Error(w, conflictErr.Error(), http.StatusConflict)
		return
	}
	if forbiddenErr != nil {
		http.Error(w, forbiddenErr.Error(), http.StatusForbidden)
		return
	}
	if validationErr != nil {
		if aclEnabled {
			http.Error(w, "invalid or conflicting route configuration", http.StatusBadRequest)
			return
		}
		http.Error(w, "invalid route: "+validationErr.Error(), http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, "update dynamic route failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"route": name})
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
	var forbiddenErr error
	var conflictErr error
	deleted, err := s.store.DeleteDynamicRouteValidated(name, func() error {
		cfg, _, acl := s.configSnapshot()
		if !acl.CanAction(p, cfg.Spec.Overlay.Driver, name, v1alpha1.UIActionDelete) {
			forbiddenErr = errors.New("forbidden by ui acl")
			return forbiddenErr
		}
		for _, decl := range cfg.Spec.Routes {
			if decl.Name == name {
				conflictErr = errors.New("cannot delete declarative route (toggle instead)")
				return conflictErr
			}
		}
		return nil
	})
	if forbiddenErr != nil {
		http.Error(w, forbiddenErr.Error(), http.StatusForbidden)
		return
	}
	if conflictErr != nil {
		http.Error(w, conflictErr.Error(), http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(w, "delete failed", http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "route not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	cfg, _, acl := s.configSnapshot()
	if !acl.CanReload(p, cfg.Spec.Overlay.Driver) {
		http.Error(w, "forbidden by ui acl", http.StatusForbidden)
		return
	}
	var errs []error
	if s.certReloader != nil {
		if err := s.certReloader.Reload(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.onReload != nil {
		if err := s.onReload(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		s.logger.Warn("cell reload failed", "errors", errors.Join(errs...))
		http.Error(w, "reload failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reloaded": true})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
