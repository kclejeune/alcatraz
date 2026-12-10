package cell

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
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
	"github.com/kclejeune/alcatraz/internal/telemetry"
	"github.com/kclejeune/alcatraz/internal/ui"
)

type routeGroupKey struct {
	bindAddr string
	port     int
	protocol v1alpha1.Protocol
}

// routeManager owns the live listeners for declarative and UI-managed routes, supporting live
// reconciliation on UI toggles/mutations, shared-port HostMux/SNIMux dispatch, and TLS reloads.
type routeManager struct {
	cfg          *v1alpha1.Cell
	cellBindAddr string
	stateDir     string
	dialer       *driver.Dialer
	overlayLn    driver.OverlayListener
	resolver     secrets.Resolver
	auditor      *audit.Logger
	collector    *metrics.Collector
	tp           *telemetry.Provider
	uiStore      *ui.Store
	logger       *slog.Logger

	mu       sync.Mutex
	stopped  bool
	hasGood  bool
	lastGood ui.State
	cancel   context.CancelFunc
	stops    []func()
	reloads  []func() error
	wg       sync.WaitGroup
}

// Reconcile stops currently running route listeners and starts listeners for all currently enabled
// declarative and UI-managed routes from the current uiStore snapshot.
func (rm *routeManager) Reconcile(parentCtx context.Context) error {
	var snap ui.State
	if rm.uiStore != nil {
		snap = rm.uiStore.Snapshot()
	}
	return rm.ReconcileState(parentCtx, snap)
}

// ReconcileState applies snap atomically: if starting any candidate listener fails, it tears down
// the partial candidate and restores the previous working route set before returning the error.
func (rm *routeManager) ReconcileState(parentCtx context.Context, snap ui.State) error {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	if rm.stopped {
		return errors.New("route manager is stopped")
	}

	prevGood := rm.lastGood
	hadGood := rm.hasGood

	rm.stopAllLocked()

	if err := rm.startStateLocked(parentCtx, snap); err != nil {
		rm.stopAllLocked()
		if hadGood {
			if rbErr := rm.startStateLocked(parentCtx, prevGood); rbErr != nil {
				rm.logger.Error("rollback to previous routes failed", "error", rbErr)
			}
		}
		return err
	}
	rm.lastGood = snap
	rm.hasGood = true
	return nil
}

func (rm *routeManager) startStateLocked(parentCtx context.Context, snap ui.State) error {
	runCtx, cancel := context.WithCancel(parentCtx)
	rm.cancel = cancel

	effectiveRoutes := append([]v1alpha1.RouteSpec(nil), rm.cfg.Spec.Routes...)
	routeToggles := snap.RouteToggles
	effectiveRoutes = append(effectiveRoutes, snap.DynamicRoutes...)

	// Validate the full merged route set (declarative + persisted dynamic routes) against the
	// current Cell manifest before binding any listeners.
	mergedCell := *rm.cfg
	mergedCell.Spec.Routes = effectiveRoutes
	if err := mergedCell.Validate(); err != nil {
		return fmt.Errorf("validate merged routes: %w", err)
	}

	var enabledRoutes []v1alpha1.RouteSpec
	for _, r := range effectiveRoutes {
		enabled := r.IsEnabled()
		if v, ok := routeToggles[r.Name]; ok {
			enabled = v
		}
		if !enabled {
			rm.logger.Info("skipping disabled route", "route", r.Name)
			continue
		}
		if rm.overlayLn != nil && (r.Listen.Protocol == v1alpha1.ProtocolUDP || r.Listen.HTTP3) {
			return fmt.Errorf(
				"route %q: UDP/HTTP3 cannot bind on overlay-listener cells",
				r.Name,
			)
		}
		enabledRoutes = append(enabledRoutes, r)
	}

	// Group routes by (bindAddr, port, protocol) to wire shared-port HostMux / SNIMux cleanly.
	var order []routeGroupKey
	groups := make(map[routeGroupKey][]v1alpha1.RouteSpec)
	for _, r := range enabledRoutes {
		k := routeGroupKey{
			bindAddr: r.EffectiveAddress(rm.cellBindAddr),
			port:     r.Listen.Port,
			protocol: r.Listen.Protocol,
		}
		if _, seen := groups[k]; !seen {
			order = append(order, k)
		}
		groups[k] = append(groups[k], r)
	}

	for _, key := range order {
		group := groups[key]
		var err error
		if len(group) == 1 {
			err = rm.startSingleLocked(runCtx, group[0])
		} else {
			err = rm.startSharedGroupLocked(runCtx, key, group)
		}
		if err != nil {
			rm.stopAllLocked()
			return err
		}
	}
	return nil
}

// ReloadTLS triggers an immediate TLS certificate reload on all active file-backed L7 routes.
func (rm *routeManager) ReloadTLS() error {
	rm.mu.Lock()
	reloads := make([]func() error, len(rm.reloads))
	copy(reloads, rm.reloads)
	rm.mu.Unlock()
	var errs []error
	for _, fn := range reloads {
		if err := fn(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// StopAll tears down all active route listeners and waits for their goroutines to exit.
func (rm *routeManager) StopAll() {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	rm.stopped = true
	rm.stopAllLocked()
}

func (rm *routeManager) stopAllLocked() {
	if rm.cancel != nil {
		rm.cancel()
		rm.cancel = nil
	}
	for _, stop := range rm.stops {
		stop()
	}
	rm.stops = nil
	rm.reloads = nil
	rm.wg.Wait()
}

func (rm *routeManager) bindOverlay(r v1alpha1.RouteSpec) (net.Listener, error) {
	rawLn, err := rm.overlayLn.Listen("tcp", ":"+strconv.Itoa(r.Listen.Port))
	if err != nil {
		return nil, fmt.Errorf("overlay listen :%d for route %q: %w", r.Listen.Port, r.Name, err)
	}
	if r.Auth.Inbound.Mode == v1alpha1.InboundAuthOverlayIdentity {
		wrapped, err := auth.WrapOverlayListener(
			rawLn,
			rm.overlayLn,
			r.Auth.Inbound.OverlayIdentity,
			rm.logger,
		)
		if err != nil {
			_ = rawLn.Close()
			return nil, fmt.Errorf("route %q overlayIdentity listener: %w", r.Name, err)
		}
		return wrapped, nil
	}
	return rawLn, nil
}

func (rm *routeManager) startSingleLocked(runCtx context.Context, r v1alpha1.RouteSpec) error {
	effSources := r.EffectiveSources(rm.cfg.Spec.Sources)
	bindAddr := r.EffectiveAddress(rm.cellBindAddr)

	switch r.Listen.Protocol {
	case v1alpha1.ProtocolTCP:
		tcpRoute := proxy.NewTCPRoute(
			rm.cfg.Metadata.Name,
			r,
			bindAddr,
			effSources,
			rm.dialer,
			rm.auditor,
			rm.collector,
			rm.tp,
			rm.logger,
		)
		if rm.overlayLn != nil {
			ovLn, err := rm.bindOverlay(r)
			if err != nil {
				return err
			}
			if _, err := tcpRoute.ListenWith(ovLn); err != nil {
				return err
			}
		} else if _, err := tcpRoute.Listen(runCtx); err != nil {
			return err
		}
		rm.stops = append(rm.stops, func() { _ = tcpRoute.Close() })
		rm.wg.Add(1)
		go func(name string) {
			defer rm.wg.Done()
			if err := tcpRoute.Serve(runCtx); err != nil {
				rm.logger.Warn("tcp route error", "route", name, "error", err)
			}
		}(r.Name)

	case v1alpha1.ProtocolUDP:
		udpRoute, err := proxy.NewUDPRoute(
			rm.cfg.Metadata.Name,
			r,
			bindAddr,
			effSources,
			rm.dialer,
			rm.auditor,
			rm.collector,
			rm.tp,
			rm.logger,
		)
		if err != nil {
			return err
		}
		if _, err := udpRoute.Listen(runCtx); err != nil {
			return err
		}
		rm.stops = append(rm.stops, func() { _ = udpRoute.Close() })
		rm.wg.Add(1)
		go func(name string) {
			defer rm.wg.Done()
			if err := udpRoute.Serve(runCtx); err != nil {
				rm.logger.Warn("udp route error", "route", name, "error", err)
			}
		}(r.Name)

	case v1alpha1.ProtocolTLSPassthrough:
		sniRoute := proxy.NewTLSPassthroughRoute(
			rm.cfg.Metadata.Name,
			r,
			bindAddr,
			effSources,
			rm.dialer,
			rm.auditor,
			rm.collector,
			rm.tp,
			rm.logger,
		)
		if rm.overlayLn != nil {
			ovLn, err := rm.bindOverlay(r)
			if err != nil {
				return err
			}
			if _, err := sniRoute.ListenWith(ovLn); err != nil {
				return err
			}
		} else if _, err := sniRoute.Listen(runCtx); err != nil {
			return err
		}
		rm.stops = append(rm.stops, func() { _ = sniRoute.Close() })
		rm.wg.Add(1)
		go func(name string) {
			defer rm.wg.Done()
			if err := sniRoute.Serve(runCtx); err != nil {
				rm.logger.Warn("tls-passthrough route error", "route", name, "error", err)
			}
		}(r.Name)

	case v1alpha1.ProtocolHTTP, v1alpha1.ProtocolHTTPS, v1alpha1.ProtocolGRPC:
		l7Route, err := proxy.NewL7Route(
			rm.cfg.Metadata.Name,
			r,
			bindAddr,
			rm.stateDir,
			effSources,
			rm.dialer,
			rm.resolver,
			rm.auditor,
			rm.collector,
			rm.tp,
			rm.logger,
		)
		if err != nil {
			return err
		}
		if rm.overlayLn != nil {
			ovLn, err := rm.bindOverlay(r)
			if err != nil {
				_ = l7Route.Close()
				return err
			}
			if _, err := l7Route.ListenWith(runCtx, ovLn); err != nil {
				_ = l7Route.Close()
				return err
			}
		} else if _, err := l7Route.Listen(runCtx); err != nil {
			_ = l7Route.Close()
			return err
		}
		rm.stops = append(rm.stops, func() { _ = l7Route.Close() })
		routeName := r.Name
		rm.reloads = append(rm.reloads, func() error {
			if err := l7Route.ReloadTLS(); err != nil {
				rm.logger.Warn("tls reload failed", "route", routeName, "error", err)
				return err
			}
			return nil
		})
		rm.wg.Add(1)
		go func(name string) {
			defer rm.wg.Done()
			if err := l7Route.Serve(runCtx); err != nil {
				rm.logger.Warn("l7 route error", "route", name, "error", err)
			}
		}(r.Name)

	default:
		return fmt.Errorf("route %q: unsupported protocol %q", r.Name, r.Listen.Protocol)
	}
	return nil
}

func (rm *routeManager) startSharedGroupLocked(
	runCtx context.Context,
	key routeGroupKey,
	group []v1alpha1.RouteSpec,
) error {
	switch key.protocol {
	case v1alpha1.ProtocolTLSPassthrough:
		return rm.startSharedSNILocked(runCtx, key, group)
	case v1alpha1.ProtocolHTTP, v1alpha1.ProtocolHTTPS:
		return rm.startSharedL7Locked(runCtx, key, group)
	default:
		return fmt.Errorf("shared port %d not supported for protocol %q", key.port, key.protocol)
	}
}

func (rm *routeManager) startSharedSNILocked(
	runCtx context.Context,
	key routeGroupKey,
	group []v1alpha1.RouteSpec,
) error {
	handlers := make(map[string]proxy.SNIRouteHandler)
	for _, r := range group {
		effSources := r.EffectiveSources(rm.cfg.Spec.Sources)
		allow, err := source.ParseAllowlist(effSources.CIDRs)
		if err != nil {
			return fmt.Errorf("route %q sources: %w", r.Name, err)
		}
		var overlayAuthz *auth.OverlayIdentityAuthorizer
		if r.Auth.Inbound.Mode == v1alpha1.InboundAuthOverlayIdentity {
			overlayAuthz, err = auth.NewOverlayIdentityAuthorizer(r.Auth.Inbound.OverlayIdentity)
			if err != nil {
				return fmt.Errorf("route %q overlayIdentity: %w", r.Name, err)
			}
		}
		sniRoute := proxy.NewTLSPassthroughRoute(
			rm.cfg.Metadata.Name,
			r,
			key.bindAddr,
			effSources,
			rm.dialer,
			rm.auditor,
			rm.collector,
			rm.tp,
			rm.logger,
		)
		wrappedHandler := func(ctx context.Context, conn net.Conn) {
			ip, ok := source.AddrIP(conn.RemoteAddr())
			if !ok || !allow.Contains(ip) {
				_ = conn.Close()
				return
			}
			if overlayAuthz != nil {
				peer := extractPeerFromConn(conn)
				if _, err := overlayAuthz.Authorize(peer); err != nil {
					_ = conn.Close()
					return
				}
			}
			sniRoute.HandleConn(ctx, conn)
		}
		for _, sni := range r.Listen.SNI {
			handlers[strings.ToLower(strings.TrimSpace(sni))] = wrappedHandler
		}
	}
	sniMux := proxy.NewSNIMux(handlers)

	unionSources, err := unionGroupSources(group, rm.cfg.Spec.Sources)
	if err != nil {
		return err
	}
	var rawLn net.Listener
	if rm.overlayLn != nil {
		rawLn, err = rm.bindOverlayShared(key.port, group)
	} else {
		var lc net.ListenConfig
		rawLn, err = lc.Listen(
			runCtx,
			"tcp",
			net.JoinHostPort(key.bindAddr, strconv.Itoa(key.port)),
		)
	}
	if err != nil {
		return err
	}
	wrapped, err := source.WrapListener(rawLn, unionSources)
	if err != nil {
		_ = rawLn.Close()
		return err
	}

	rm.stops = append(rm.stops, func() { _ = wrapped.Close() })
	rm.wg.Add(1)
	go func() {
		defer rm.wg.Done()
		sem := make(chan struct{}, 256)
		var connWG sync.WaitGroup
		for {
			conn, aErr := wrapped.Accept()
			if aErr != nil {
				if runCtx.Err() != nil || errors.Is(aErr, net.ErrClosed) {
					break
				}
				rm.logger.Warn("shared sni accept error", "port", key.port, "error", aErr)
				continue
			}
			select {
			case sem <- struct{}{}:
			default:
				_ = conn.Close()
				continue
			}
			connWG.Add(1)
			go func(c net.Conn) {
				defer connWG.Done()
				defer func() { <-sem }()
				sniMux.Dispatch(runCtx, c)
			}(conn)
		}
		connWG.Wait()
	}()
	return nil
}

func (rm *routeManager) startSharedL7Locked(
	runCtx context.Context,
	key routeGroupKey,
	group []v1alpha1.RouteSpec,
) error {
	var hostPathRoutes []proxy.HostPathRoute
	tlsByHost := make(map[string]*tls.Config)
	var defaultTLS *tls.Config
	var built []*proxy.L7Route
	var cleanups []func()

	cleanupAll := func() {
		for _, b := range built {
			_ = b.Close()
		}
		for _, fn := range cleanups {
			fn()
		}
	}

	for _, r := range group {
		effSources := r.EffectiveSources(rm.cfg.Spec.Sources)
		allow, err := source.ParseAllowlist(effSources.CIDRs)
		if err != nil {
			cleanupAll()
			return fmt.Errorf("route %q sources: %w", r.Name, err)
		}
		var overlayAuthz *auth.OverlayIdentityAuthorizer
		if r.Auth.Inbound.Mode == v1alpha1.InboundAuthOverlayIdentity {
			overlayAuthz, err = auth.NewOverlayIdentityAuthorizer(r.Auth.Inbound.OverlayIdentity)
			if err != nil {
				cleanupAll()
				return fmt.Errorf("route %q overlayIdentity: %w", r.Name, err)
			}
		}
		l7, err := proxy.NewL7Route(
			rm.cfg.Metadata.Name,
			r,
			key.bindAddr,
			rm.stateDir,
			effSources,
			rm.dialer,
			rm.resolver,
			rm.auditor,
			rm.collector,
			rm.tp,
			rm.logger,
		)
		if err != nil {
			cleanupAll()
			return err
		}
		built = append(built, l7)
		h, closeIdle := l7.BuildHandler(runCtx, 0)
		cleanups = append(cleanups, closeIdle)

		// Enforce per-route source CIDR allowlist and overlay identity after Host/Path dispatch.
		routeAllow := allow
		routeOverlayAuthz := overlayAuthz
		baseHandler := h
		guarded := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			ip, ok := source.AddrStringIP(req.RemoteAddr)
			if !ok || !routeAllow.Contains(ip) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if routeOverlayAuthz != nil {
				peer := auth.OverlayPeerFromContext(req.Context())
				ident, err := routeOverlayAuthz.Authorize(peer)
				if err != nil {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				var groups []string
				if peer != nil {
					groups = append([]string(nil), peer.Tags...)
				}
				req = req.WithContext(auth.WithPrincipal(req.Context(), auth.Principal{
					User:   ident,
					Groups: groups,
				}))
			}
			baseHandler.ServeHTTP(w, req)
		})

		paths := r.Listen.Paths
		if len(paths) == 0 {
			paths = []string{"/"}
		}
		rtTLS := l7.BuildTLSConfig()
		if defaultTLS == nil && rtTLS != nil {
			defaultTLS = rtTLS
		}
		for _, host := range r.Listen.Hosts {
			normH := normalizeRouteHost(host)
			if rtTLS != nil && normH != "" {
				if _, exists := tlsByHost[normH]; !exists {
					tlsByHost[normH] = rtTLS
				}
			}
			for _, p := range paths {
				hostPathRoutes = append(hostPathRoutes, proxy.HostPathRoute{
					Host:    host,
					Path:    p,
					Handler: guarded,
				})
			}
		}
	}

	unionSources, err := unionGroupSources(group, rm.cfg.Spec.Sources)
	if err != nil {
		cleanupAll()
		return err
	}
	var rawLn net.Listener
	if rm.overlayLn != nil {
		rawLn, err = rm.bindOverlayShared(key.port, group)
	} else {
		var lc net.ListenConfig
		rawLn, err = lc.Listen(
			runCtx,
			"tcp",
			net.JoinHostPort(key.bindAddr, strconv.Itoa(key.port)),
		)
	}
	if err != nil {
		cleanupAll()
		return err
	}
	wrapped, err := source.WrapListener(rawLn, unionSources)
	if err != nil {
		_ = rawLn.Close()
		cleanupAll()
		return err
	}
	var ln net.Listener = wrapped
	if defaultTLS != nil {
		parentTLS := defaultTLS.Clone()
		parentTLS.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if cfg, ok := tlsByHost[normalizeRouteHost(hello.ServerName)]; ok {
				return cfg, nil
			}
			return defaultTLS, nil
		}
		ln = tls.NewListener(wrapped, parentTLS)
	}

	srv := &http.Server{
		Handler:           proxy.NewHostPathMux(hostPathRoutes),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		BaseContext: func(net.Listener) context.Context {
			return runCtx
		},
		ConnContext: proxy.EnrichConnContext,
	}

	rm.stops = append(rm.stops, func() {
		sCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := srv.Shutdown(sCtx); err != nil {
			_ = srv.Close()
		}
		cleanupAll()
	})
	for _, b := range built {
		route := b
		rm.reloads = append(rm.reloads, func() error {
			return route.ReloadTLS()
		})
	}

	rm.wg.Add(1)
	go func() {
		defer rm.wg.Done()
		if sErr := srv.Serve(ln); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			rm.logger.Warn("shared l7 server error", "port", key.port, "error", sErr)
		}
	}()
	return nil
}

func (rm *routeManager) bindOverlayShared(
	port int,
	group []v1alpha1.RouteSpec,
) (net.Listener, error) {
	rawLn, err := rm.overlayLn.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		return nil, fmt.Errorf("overlay listen :%d: %w", port, err)
	}
	needsWhoIs := false
	for _, r := range group {
		if r.Auth.Inbound.Mode == v1alpha1.InboundAuthOverlayIdentity {
			needsWhoIs = true
			break
		}
	}
	if needsWhoIs {
		wrapped, err := auth.WrapOverlayWhoIsOnly(rawLn, rm.overlayLn, rm.logger)
		if err != nil {
			_ = rawLn.Close()
			return nil, fmt.Errorf("shared overlay WhoIs listener :%d: %w", port, err)
		}
		return wrapped, nil
	}
	return rawLn, nil
}

func unionGroupSources(
	group []v1alpha1.RouteSpec,
	cellSources *v1alpha1.SourcePolicy,
) (*v1alpha1.SourcePolicy, error) {
	if len(group) == 0 {
		return nil, errors.New("empty shared route group")
	}
	first := group[0].EffectiveSources(cellSources)
	if first == nil {
		return nil, errors.New("shared route group missing source policy")
	}
	seen := make(map[string]struct{})
	var cidrs []string
	var pp *v1alpha1.ProxyProtocolSpec
	if first.ProxyProtocol != nil {
		cp := *first.ProxyProtocol
		pp = &cp
	}
	for _, r := range group {
		eff := r.EffectiveSources(cellSources)
		if eff == nil {
			return nil, fmt.Errorf("route %q missing source policy", r.Name)
		}
		rPPEnabled := eff.ProxyProtocol != nil
		if (pp != nil) != rPPEnabled {
			return nil, fmt.Errorf(
				"shared port route %q has mismatched sources.proxyProtocol",
				r.Name,
			)
		}
		if pp != nil && !equalStringSets(pp.TrustedProxies, eff.ProxyProtocol.TrustedProxies) {
			return nil, fmt.Errorf(
				"shared port route %q has mismatched sources.proxyProtocol.trustedProxies",
				r.Name,
			)
		}
		for _, c := range eff.CIDRs {
			if _, ok := seen[c]; !ok {
				seen[c] = struct{}{}
				cidrs = append(cidrs, c)
			}
		}
	}
	return &v1alpha1.SourcePolicy{
		CIDRs:         cidrs,
		ProxyProtocol: pp,
	}, nil
}

func equalStringSets(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := make(map[string]int, len(a))
	for _, s := range a {
		m[strings.TrimSpace(s)]++
	}
	for _, s := range b {
		k := strings.TrimSpace(s)
		if m[k] == 0 {
			return false
		}
		m[k]--
	}
	return true
}

func extractPeerFromConn(c net.Conn) *driver.PeerIdentity {
	type netConnUnwrapper interface {
		NetConn() net.Conn
	}
	for c != nil {
		if oc, ok := c.(*auth.OverlayIdentityConn); ok {
			return oc.Peer
		}
		if u, ok := c.(netConnUnwrapper); ok {
			c = u.NetConn()
			continue
		}
		break
	}
	return nil
}

func normalizeRouteHost(hostport string) string {
	hostport = strings.TrimSpace(hostport)
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		hostport = host
	}
	return strings.ToLower(strings.TrimSuffix(hostport, "."))
}
