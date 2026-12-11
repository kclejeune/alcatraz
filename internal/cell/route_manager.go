package cell

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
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
	"github.com/kclejeune/alcatraz/internal/tlsutil"
	"github.com/kclejeune/alcatraz/internal/ui"
)

type routeGroupKey struct {
	bindAddr string
	port     int
	protocol v1alpha1.Protocol
}

type groupEntry struct {
	Route   v1alpha1.RouteSpec `json:"route"`
	Enabled bool               `json:"enabled"`
}

type activeGroup struct {
	fingerprint string
	entries     []groupEntry
	cancel      context.CancelFunc
	stops       []func()
	reloads     []func() error
	certInfo    map[string]func() *tlsutil.CertInfo
	wg          sync.WaitGroup
}

func (ag *activeGroup) stop() {
	if ag == nil {
		return
	}
	if ag.cancel != nil {
		ag.cancel()
		ag.cancel = nil
	}
	for _, fn := range ag.stops {
		fn()
	}
	ag.stops = nil
	ag.reloads = nil
	ag.wg.Wait()
}

// routeManager owns the live listeners for declarative and UI-managed routes, supporting
// incremental per-group live reconciliation on UI toggles/mutations, shared-port HostMux/SNIMux
// dispatch with disabled-path deny handlers, and TLS reloads.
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
	prober       *upstreamProber
	logger       *slog.Logger

	mu           sync.Mutex
	stopped      bool
	groups       map[routeGroupKey]*activeGroup
	bouncers     map[string]*source.CrowdSecBouncer
	groupBouncer map[routeGroupKey][]string
}

// ReloadConfig hot-reloads the declarative Cell configuration (routes and source policies) and
// incrementally reconciles only changed listener groups. When a UI store is present, the reload
// is serialized under the store mutation lock so concurrent UI deletes/toggles cannot be undone.
func (rm *routeManager) ReloadConfig(
	parentCtx context.Context,
	newCfg *v1alpha1.Cell,
	onCommit func(),
) error {
	apply := func(snap ui.State) error {
		rm.mu.Lock()
		defer rm.mu.Unlock()
		if err := rm.reconcileStateLocked(parentCtx, newCfg, snap); err != nil {
			return err
		}
		if onCommit != nil {
			onCommit()
		}
		return nil
	}
	if rm.uiStore != nil {
		return rm.uiStore.WithMutationLock(apply)
	}
	return apply(ui.State{})
}

// Reconcile reconciles route listeners to match the current uiStore snapshot.
func (rm *routeManager) Reconcile(parentCtx context.Context) error {
	var snap ui.State
	if rm.uiStore != nil {
		snap = rm.uiStore.Snapshot()
	}
	return rm.ReconcileState(parentCtx, snap)
}

// ReconcileState validates snap before touching any live listener, then incrementally reconciles
// only added, removed, or modified (bindAddr, port, protocol) groups without interrupting
// unrelated routes. If starting a changed group fails, it rolls back affected groups.
func (rm *routeManager) ReconcileState(parentCtx context.Context, snap ui.State) error {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	return rm.reconcileStateLocked(parentCtx, rm.cfg, snap)
}

func (rm *routeManager) reconcileStateLocked(
	parentCtx context.Context,
	candCfg *v1alpha1.Cell,
	snap ui.State,
) error {
	if rm.stopped {
		return errors.New("route manager is stopped")
	}
	if rm.groups == nil {
		rm.groups = make(map[routeGroupKey]*activeGroup)
	}
	prevCfg := rm.cfg

	if candCfg.Spec.UI != nil && len(candCfg.Spec.UI.AllowedUpstreams) > 0 {
		for _, dr := range snap.DynamicRoutes {
			if err := ui.ValidateAllowedUpstream(
				dr.Upstream.Host,
				candCfg.Spec.UI.AllowedUpstreams,
			); err != nil {
				return fmt.Errorf("dynamic route %q: %w", dr.Name, err)
			}
		}
	}

	effectiveRoutes := append([]v1alpha1.RouteSpec(nil), candCfg.Spec.Routes...)
	routeToggles := snap.RouteToggles
	effectiveRoutes = append(effectiveRoutes, snap.DynamicRoutes...)

	// Validate the full merged route set BEFORE touching any live listeners.
	mergedCell := *candCfg
	mergedCell.Spec.Routes = effectiveRoutes
	if err := mergedCell.Validate(); err != nil {
		return fmt.Errorf("validate merged routes: %w", err)
	}

	var order []routeGroupKey
	allGroups := make(map[routeGroupKey][]groupEntry)
	enabledCounts := make(map[routeGroupKey]int)
	for _, r := range effectiveRoutes {
		enabled := r.IsEnabled()
		if v, ok := routeToggles[r.Name]; ok {
			enabled = v
		}
		if enabled && rm.overlayLn != nil &&
			(r.Listen.Protocol == v1alpha1.ProtocolUDP || r.Listen.HTTP3) {
			return fmt.Errorf(
				"route %q: UDP/HTTP3 cannot bind on overlay-listener cells",
				r.Name,
			)
		}
		k := routeGroupKey{
			bindAddr: r.EffectiveAddress(rm.cellBindAddr),
			port:     r.Listen.Port,
			protocol: r.Listen.Protocol,
		}
		if _, seen := allGroups[k]; !seen {
			order = append(order, k)
		}
		allGroups[k] = append(allGroups[k], groupEntry{Route: r, Enabled: enabled})
		if enabled {
			enabledCounts[k]++
		}
	}

	// Build desired active groups (groups with >= 1 enabled route). Disabled siblings on a shared
	// port remain in the group as explicit deny handlers so traffic never falls through to a
	// broader catch-all route.
	desired := make(map[routeGroupKey][]groupEntry)
	desiredFP := make(map[routeGroupKey]string)
	for _, k := range order {
		if enabledCounts[k] == 0 {
			for _, e := range allGroups[k] {
				rm.logger.Info("skipping disabled route", "route", e.Route.Name)
			}
			continue
		}
		desired[k] = allGroups[k]
		desiredFP[k] = groupFingerprint(allGroups[k], candCfg.Spec.Sources)
	}

	// Pre-validate shared listener source/PROXY policies for every desired group BEFORE stopping
	// any live listener so a rejected update never interrupts existing traffic.
	for _, k := range order {
		entries, want := desired[k]
		if !want || len(entries) <= 1 {
			continue
		}
		var enabledRoutes []v1alpha1.RouteSpec
		for _, e := range entries {
			if e.Enabled {
				enabledRoutes = append(enabledRoutes, e.Route)
			}
		}
		if _, err := unionGroupSources(enabledRoutes, candCfg.Spec.Sources); err != nil {
			return err
		}
	}

	// Track previous state of modified/removed groups for per-group rollback on failure.
	removedEntries := make(map[routeGroupKey][]groupEntry)
	for k, existing := range rm.groups {
		if fp, ok := desiredFP[k]; !ok || fp != existing.fingerprint {
			removedEntries[k] = existing.entries
			existing.stop()
			delete(rm.groups, k)
		}
	}

	var started []routeGroupKey
	for _, k := range order {
		entries, want := desired[k]
		if !want {
			continue
		}
		if _, unchanged := rm.groups[k]; unchanged {
			continue
		}
		ag, err := rm.startGroupLocked(parentCtx, candCfg, k, entries, desiredFP[k])
		if err != nil {
			// Roll back only the groups modified during this reconcile using prevCfg.
			for _, sk := range started {
				if g, ok := rm.groups[sk]; ok {
					g.stop()
					delete(rm.groups, sk)
				}
			}
			for rk, prevEntries := range removedEntries {
				prevFP := groupFingerprint(prevEntries, prevCfg.Spec.Sources)
				if prevAG, rbErr := rm.startGroupLocked(
					parentCtx,
					prevCfg,
					rk,
					prevEntries,
					prevFP,
				); rbErr == nil {
					rm.groups[rk] = prevAG
				} else {
					rm.logger.Error("rollback group failed", "port", rk.port, "error", rbErr)
				}
			}
			rm.pruneUnusedBouncersLocked()
			return err
		}
		rm.groups[k] = ag
		started = append(started, k)
	}
	rm.cfg = candCfg
	rm.pruneUnusedBouncersLocked()
	if rm.prober != nil {
		var probeRoutes []v1alpha1.RouteSpec
		for _, k := range order {
			for _, e := range desired[k] {
				if e.Enabled {
					probeRoutes = append(probeRoutes, e.Route)
				}
			}
		}
		rm.prober.Update(parentCtx, probeRoutes)
	}
	return nil
}

func crowdsecBouncerKey(lapiURL string, apiKey []byte) string {
	sum := sha256.Sum256(apiKey)
	return fmt.Sprintf(
		"%s|%s",
		strings.TrimRight(strings.TrimSpace(lapiURL), "/"),
		hex.EncodeToString(sum[:]),
	)
}

func (rm *routeManager) pruneUnusedBouncersLocked() {
	if len(rm.bouncers) == 0 {
		return
	}
	activeKeys := make(map[string]struct{})
	for k := range rm.groups {
		for _, bk := range rm.groupBouncer[k] {
			activeKeys[bk] = struct{}{}
		}
	}
	for k := range rm.groupBouncer {
		if _, ok := rm.groups[k]; !ok {
			delete(rm.groupBouncer, k)
		}
	}
	for k, b := range rm.bouncers {
		if _, keep := activeKeys[k]; !keep {
			b.Close()
			delete(rm.bouncers, k)
		}
	}
}

func (rm *routeManager) getOrCreateBouncerLocked(
	groupKey routeGroupKey,
	cs *v1alpha1.CrowdSecConfig,
) (*source.CrowdSecBouncer, error) {
	if cs == nil || !cs.Enabled {
		return nil, nil
	}
	if rm.bouncers == nil {
		rm.bouncers = make(map[string]*source.CrowdSecBouncer)
	}
	if rm.groupBouncer == nil {
		rm.groupBouncer = make(map[routeGroupKey][]string)
	}
	apiKeyBytes, err := rm.resolver.Resolve(cs.APIKeyRef)
	if err != nil {
		return nil, fmt.Errorf("crowdsec apiKeyRef: %w", err)
	}
	key := crowdsecBouncerKey(cs.LAPIURL, apiKeyBytes)
	rm.groupBouncer[groupKey] = append(rm.groupBouncer[groupKey], key)
	if existing, ok := rm.bouncers[key]; ok {
		return existing, nil
	}
	b, err := source.NewCrowdSecBouncer(cs, string(apiKeyBytes), nil, rm.logger)
	if err != nil {
		return nil, fmt.Errorf("crowdsec bouncer: %w", err)
	}
	rm.bouncers[key] = b
	return b, nil
}

func (rm *routeManager) startGroupLocked(
	parentCtx context.Context,
	cfg *v1alpha1.Cell,
	key routeGroupKey,
	entries []groupEntry,
	fp string,
) (*activeGroup, error) {
	groupCtx, cancel := context.WithCancel(parentCtx)
	ag := &activeGroup{
		fingerprint: fp,
		entries:     entries,
		cancel:      cancel,
	}
	if rm.groupBouncer != nil {
		delete(rm.groupBouncer, key)
	}
	var err error
	if len(entries) == 1 {
		err = rm.startSingleLocked(groupCtx, cfg, ag, key, entries[0].Route)
	} else {
		err = rm.startSharedGroupLocked(groupCtx, cfg, ag, key, entries)
	}
	if err != nil {
		delete(rm.groupBouncer, key)
		ag.stop()
		return nil, err
	}
	return ag, nil
}

func groupFingerprint(entries []groupEntry, cellSources *v1alpha1.SourcePolicy) string {
	raw, _ := json.Marshal(struct {
		Entries []groupEntry           `json:"entries"`
		Sources *v1alpha1.SourcePolicy `json:"sources,omitempty"`
	}{Entries: entries, Sources: cellSources})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ReloadTLS triggers an immediate TLS certificate reload on all active file-backed L7 routes.
func (rm *routeManager) ReloadTLS() error {
	rm.mu.Lock()
	var reloads []func() error
	for _, ag := range rm.groups {
		reloads = append(reloads, ag.reloads...)
	}
	rm.mu.Unlock()
	var errs []error
	for _, fn := range reloads {
		if err := fn(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// CertInfo returns leaf TLS certificate metadata for an active file-backed L7 route, if any.
func (rm *routeManager) CertInfo(routeName string) *tlsutil.CertInfo {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	for _, ag := range rm.groups {
		if fn, ok := ag.certInfo[routeName]; ok && fn != nil {
			return fn()
		}
	}
	return nil
}

// StopAll tears down all active route listeners and waits for their goroutines to exit.
func (rm *routeManager) StopAll() {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	rm.stopped = true
	if rm.prober != nil {
		rm.prober.Stop()
	}
	for k, ag := range rm.groups {
		ag.stop()
		delete(rm.groups, k)
	}
	for k, b := range rm.bouncers {
		b.Close()
		delete(rm.bouncers, k)
	}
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

func (rm *routeManager) startSingleLocked(
	runCtx context.Context,
	cfg *v1alpha1.Cell,
	ag *activeGroup,
	key routeGroupKey,
	r v1alpha1.RouteSpec,
) error {
	effSources := r.EffectiveSources(cfg.Spec.Sources)
	bindAddr := r.EffectiveAddress(rm.cellBindAddr)

	switch r.Listen.Protocol {
	case v1alpha1.ProtocolTCP:
		tcpRoute := proxy.NewTCPRoute(
			cfg.Metadata.Name,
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
		ag.stops = append(ag.stops, func() { _ = tcpRoute.Close() })
		ag.wg.Add(1)
		go func(name string) {
			defer ag.wg.Done()
			if err := tcpRoute.Serve(runCtx); err != nil {
				rm.logger.Warn("tcp route error", "route", name, "error", err)
			}
		}(r.Name)

	case v1alpha1.ProtocolUDP:
		udpRoute, err := proxy.NewUDPRoute(
			cfg.Metadata.Name,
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
		ag.stops = append(ag.stops, func() { _ = udpRoute.Close() })
		ag.wg.Add(1)
		go func(name string) {
			defer ag.wg.Done()
			if err := udpRoute.Serve(runCtx); err != nil {
				rm.logger.Warn("udp route error", "route", name, "error", err)
			}
		}(r.Name)

	case v1alpha1.ProtocolTLSPassthrough:
		sniRoute := proxy.NewTLSPassthroughRoute(
			cfg.Metadata.Name,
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
		ag.stops = append(ag.stops, func() { _ = sniRoute.Close() })
		ag.wg.Add(1)
		go func(name string) {
			defer ag.wg.Done()
			if err := sniRoute.Serve(runCtx); err != nil {
				rm.logger.Warn("tls-passthrough route error", "route", name, "error", err)
			}
		}(r.Name)

	case v1alpha1.ProtocolHTTP, v1alpha1.ProtocolHTTPS, v1alpha1.ProtocolGRPC:
		l7Route, err := proxy.NewL7Route(
			cfg.Metadata.Name,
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
		if effSources != nil && effSources.CrowdSec != nil && effSources.CrowdSec.Enabled {
			b, err := rm.getOrCreateBouncerLocked(key, effSources.CrowdSec)
			if err != nil {
				_ = l7Route.Close()
				return fmt.Errorf("route %q: %w", r.Name, err)
			}
			l7Route.SetCrowdSecBouncer(b, effSources.CrowdSec.FailClosed)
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
		ag.stops = append(ag.stops, func() { _ = l7Route.Close() })
		routeName := r.Name
		if ag.certInfo == nil {
			ag.certInfo = make(map[string]func() *tlsutil.CertInfo)
		}
		ag.certInfo[routeName] = l7Route.CertInfo
		ag.reloads = append(ag.reloads, func() error {
			if err := l7Route.ReloadTLS(); err != nil {
				rm.logger.Warn("tls reload failed", "route", routeName, "error", err)
				return err
			}
			return nil
		})
		ag.wg.Add(1)
		go func(name string) {
			defer ag.wg.Done()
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
	cfg *v1alpha1.Cell,
	ag *activeGroup,
	key routeGroupKey,
	entries []groupEntry,
) error {
	switch key.protocol {
	case v1alpha1.ProtocolTLSPassthrough:
		return rm.startSharedSNILocked(runCtx, cfg, ag, key, entries)
	case v1alpha1.ProtocolHTTP, v1alpha1.ProtocolHTTPS:
		return rm.startSharedL7Locked(runCtx, cfg, ag, key, entries)
	default:
		return fmt.Errorf("shared port %d not supported for protocol %q", key.port, key.protocol)
	}
}

func (rm *routeManager) startSharedSNILocked(
	runCtx context.Context,
	cfg *v1alpha1.Cell,
	ag *activeGroup,
	key routeGroupKey,
	entries []groupEntry,
) error {
	handlers := make(map[string]proxy.SNIRouteHandler)
	var enabledRoutes []v1alpha1.RouteSpec
	for _, entry := range entries {
		r := entry.Route
		if !entry.Enabled {
			for _, sni := range r.Listen.SNI {
				handlers[strings.ToLower(strings.TrimSpace(sni))] = func(_ context.Context, conn net.Conn) {
					_ = conn.Close()
				}
			}
			continue
		}
		enabledRoutes = append(enabledRoutes, r)
		effSources := r.EffectiveSources(cfg.Spec.Sources)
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
			cfg.Metadata.Name,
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

	unionSources, err := unionGroupSources(enabledRoutes, cfg.Spec.Sources)
	if err != nil {
		return err
	}
	var rawLn net.Listener
	if rm.overlayLn != nil {
		rawLn, err = rm.bindOverlayShared(key.port, enabledRoutes)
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

	ag.stops = append(ag.stops, func() { _ = wrapped.Close() })
	ag.wg.Add(1)
	go func() {
		defer ag.wg.Done()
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
	cfg *v1alpha1.Cell,
	ag *activeGroup,
	key routeGroupKey,
	entries []groupEntry,
) error {
	var hostPathRoutes []proxy.HostPathRoute
	var enabledRoutes []v1alpha1.RouteSpec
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

	disabledHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "route disabled", http.StatusServiceUnavailable)
	})

	for _, entry := range entries {
		r := entry.Route
		paths := r.Listen.Paths
		if len(paths) == 0 {
			paths = []string{"/"}
		}
		if !entry.Enabled {
			// Keep disabled routes registered as explicit deny handlers so disabling a protected
			// sub-path never falls through to a broader catch-all sibling route.
			for _, host := range r.Listen.Hosts {
				for _, p := range paths {
					hostPathRoutes = append(hostPathRoutes, proxy.HostPathRoute{
						Host:    host,
						Path:    p,
						Handler: disabledHandler,
					})
				}
			}
			continue
		}
		enabledRoutes = append(enabledRoutes, r)
		effSources := r.EffectiveSources(cfg.Spec.Sources)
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
			cfg.Metadata.Name,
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
		if effSources != nil && effSources.CrowdSec != nil && effSources.CrowdSec.Enabled {
			b, err := rm.getOrCreateBouncerLocked(key, effSources.CrowdSec)
			if err != nil {
				_ = l7.Close()
				cleanupAll()
				return fmt.Errorf("route %q: %w", r.Name, err)
			}
			l7.SetCrowdSecBouncer(b, effSources.CrowdSec.FailClosed)
		}
		built = append(built, l7)
		if ag.certInfo == nil {
			ag.certInfo = make(map[string]func() *tlsutil.CertInfo)
		}
		ag.certInfo[r.Name] = l7.CertInfo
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

	unionSources, err := unionGroupSources(enabledRoutes, cfg.Spec.Sources)
	if err != nil {
		cleanupAll()
		return err
	}
	var rawLn net.Listener
	if rm.overlayLn != nil {
		rawLn, err = rm.bindOverlayShared(key.port, enabledRoutes)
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

	ag.stops = append(ag.stops, func() {
		sCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := srv.Shutdown(sCtx); err != nil {
			_ = srv.Close()
		}
		cleanupAll()
	})
	for _, b := range built {
		route := b
		ag.reloads = append(ag.reloads, func() error {
			return route.ReloadTLS()
		})
	}

	ag.wg.Add(1)
	go func() {
		defer ag.wg.Done()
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
