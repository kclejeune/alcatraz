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

	mu      sync.Mutex
	cancel  context.CancelFunc
	stops   []func()
	reloads []func()
	wg      sync.WaitGroup
}

// Reconcile stops currently running route listeners and starts listeners for all currently enabled
// declarative and UI-managed routes.
func (rm *routeManager) Reconcile(parentCtx context.Context) error {
	rm.mu.Lock()
	defer rm.mu.Unlock()

	rm.stopAllLocked()

	runCtx, cancel := context.WithCancel(parentCtx)
	rm.cancel = cancel

	effectiveRoutes := append([]v1alpha1.RouteSpec(nil), rm.cfg.Spec.Routes...)
	var routeToggles map[string]bool
	if rm.uiStore != nil {
		snap := rm.uiStore.Snapshot()
		routeToggles = snap.RouteToggles
		effectiveRoutes = append(effectiveRoutes, snap.DynamicRoutes...)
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
func (rm *routeManager) ReloadTLS() {
	rm.mu.Lock()
	reloads := make([]func(), len(rm.reloads))
	copy(reloads, rm.reloads)
	rm.mu.Unlock()
	for _, fn := range reloads {
		fn()
	}
}

// StopAll tears down all active route listeners and waits for their goroutines to exit.
func (rm *routeManager) StopAll() {
	rm.mu.Lock()
	defer rm.mu.Unlock()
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
		rm.reloads = append(rm.reloads, func() {
			if err := l7Route.ReloadTLS(); err != nil {
				rm.logger.Warn("tls reload failed", "route", r.Name, "error", err)
			}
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
		for _, sni := range r.Listen.SNI {
			handlers[strings.ToLower(strings.TrimSpace(sni))] = sniRoute.HandleConn
		}
	}
	sniMux := proxy.NewSNIMux(handlers)

	var rawLn net.Listener
	var err error
	if rm.overlayLn != nil {
		rawLn, err = rm.bindOverlay(group[0])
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
	wrapped, err := source.WrapListener(rawLn, group[0].EffectiveSources(rm.cfg.Spec.Sources))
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
	var tlsCfg *tls.Config
	var built []*proxy.L7Route
	var cleanups []func()

	for _, r := range group {
		effSources := r.EffectiveSources(rm.cfg.Spec.Sources)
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
			for _, b := range built {
				_ = b.Close()
			}
			for _, fn := range cleanups {
				fn()
			}
			return err
		}
		built = append(built, l7)
		h, closeIdle := l7.BuildHandler(runCtx, 0)
		cleanups = append(cleanups, closeIdle)
		paths := r.Listen.Paths
		if len(paths) == 0 {
			paths = []string{"/"}
		}
		for _, host := range r.Listen.Hosts {
			for _, p := range paths {
				hostPathRoutes = append(hostPathRoutes, proxy.HostPathRoute{
					Host:    host,
					Path:    p,
					Handler: h,
				})
			}
		}
		if tlsCfg == nil {
			tlsCfg = l7.BuildTLSConfig()
		}
	}

	var rawLn net.Listener
	var err error
	if rm.overlayLn != nil {
		rawLn, err = rm.bindOverlay(group[0])
	} else {
		var lc net.ListenConfig
		rawLn, err = lc.Listen(
			runCtx,
			"tcp",
			net.JoinHostPort(key.bindAddr, strconv.Itoa(key.port)),
		)
	}
	if err != nil {
		for _, b := range built {
			_ = b.Close()
		}
		for _, fn := range cleanups {
			fn()
		}
		return err
	}
	wrapped, err := source.WrapListener(rawLn, group[0].EffectiveSources(rm.cfg.Spec.Sources))
	if err != nil {
		_ = rawLn.Close()
		for _, b := range built {
			_ = b.Close()
		}
		for _, fn := range cleanups {
			fn()
		}
		return err
	}
	var ln net.Listener = wrapped
	if tlsCfg != nil {
		ln = tls.NewListener(wrapped, tlsCfg)
	}

	srv := &http.Server{
		Handler:           proxy.NewHostPathMux(hostPathRoutes),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	rm.stops = append(rm.stops, func() {
		sCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(sCtx)
		for _, b := range built {
			_ = b.Close()
		}
		for _, fn := range cleanups {
			fn()
		}
	})
	for _, b := range built {
		route := b
		rm.reloads = append(rm.reloads, func() {
			_ = route.ReloadTLS()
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
