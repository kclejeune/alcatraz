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
	"github.com/kclejeune/alcatraz/internal/telemetry"
	"github.com/kclejeune/alcatraz/internal/tlsutil"
	"github.com/kclejeune/alcatraz/internal/ui"
)

// sharedSNIMaxConns caps concurrent connections on a shared TLS-passthrough port.
const sharedSNIMaxConns = 256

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
	failed      atomic.Bool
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
	oidcClients  map[string]*auth.OIDCClient
	auditor      *audit.Logger
	collector    *metrics.Collector
	tp           *telemetry.Provider
	uiStore      *ui.Store
	prober       *upstreamProber
	logger       *slog.Logger

	mu           sync.Mutex
	degraded     bool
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
	var previous *v1alpha1.Cell
	apply := func(snap ui.State) error {
		rm.mu.Lock()
		defer rm.mu.Unlock()
		previous = rm.cfg
		return rm.reconcileStateLocked(parentCtx, newCfg, snap)
	}
	if rm.uiStore != nil {
		restore := func(snap ui.State) error {
			rm.mu.Lock()
			defer rm.mu.Unlock()
			return rm.reconcileStateLocked(parentCtx, previous, snap)
		}
		return rm.uiStore.Transition(newCfg, apply, restore, onCommit)
	}
	if err := apply(ui.State{}); err != nil {
		return err
	}
	if onCommit != nil {
		onCommit()
	}
	return nil
}

// Reconcile reconciles route listeners to match the current uiStore snapshot.
func (rm *routeManager) Reconcile(parentCtx context.Context) error {
	return rm.ReloadConfig(parentCtx, rm.cfg, nil)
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

	mergedCell, err := snap.Merged(candCfg)
	if err != nil {
		return fmt.Errorf("validate merged routes: %w", err)
	}
	var order []routeGroupKey
	desired := make(map[routeGroupKey][]groupEntry)
	desiredFP := make(map[routeGroupKey]string)
	for _, g := range mergedCell.ListenerGroups() {
		if !g.Active {
			continue
		}
		addr := g.Address
		if addr == "" {
			addr = rm.cellBindAddr
		}
		k := routeGroupKey{bindAddr: addr, port: g.Port, protocol: g.Protocol}
		order = append(order, k)
		for _, p := range g.Entries {
			r := p.Route
			if r.IsEnabled() && rm.overlayLn != nil &&
				(g.Protocol == v1alpha1.ProtocolUDP || r.Listen.HTTP3) {
				return fmt.Errorf(
					"route %q: UDP/HTTP3 cannot bind on overlay-listener cells",
					r.Name,
				)
			}
			desired[k] = append(desired[k], groupEntry{Route: r, Enabled: r.IsEnabled()})
		}
		desiredFP[k] = groupFingerprint(desired[k])
	}
	// Pre-validate shared listener source/PROXY policies for every desired group BEFORE stopping
	// any live listener so a rejected update never interrupts existing traffic.
	for _, k := range order {
		entries, want := desired[k]
		if !want || len(entries) <= 1 {
			continue
		}
		if _, err := unionGroupSources(enabledRoutes(entries), candCfg.Spec.Sources); err != nil {
			return err
		}
	}

	// Track previous state of modified/removed groups for per-group rollback on failure.
	removedEntries := make(map[routeGroupKey][]groupEntry)
	for k, existing := range rm.groups {
		if fp, ok := desiredFP[k]; !ok || fp != existing.fingerprint || existing.failed.Load() {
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
				prevFP := groupFingerprint(prevEntries)
				if prevAG, rbErr := rm.startGroupLocked(
					parentCtx,
					prevCfg,
					rk,
					prevEntries,
					prevFP,
				); rbErr == nil {
					rm.groups[rk] = prevAG
				} else {
					rm.degraded = true
					err = errors.Join(err, fmt.Errorf("restore port %d: %w", rk.port, rbErr))
					rm.logger.Error("rollback group failed", "port", rk.port, "error", rbErr)
				}
			}
			rm.pruneUnusedBouncersLocked()
			return err
		}
		rm.groups[k] = ag
		started = append(started, k)
	}
	rm.degraded = false
	rm.cfg = candCfg
	rm.pruneUnusedBouncersLocked()
	if rm.prober != nil {
		var probeRoutes []v1alpha1.RouteSpec
		for _, k := range order {
			probeRoutes = append(probeRoutes, enabledRoutes(desired[k])...)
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
	delete(rm.groupBouncer, key)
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

// enabledRoutes returns the routes of the enabled entries, in order.
func enabledRoutes(entries []groupEntry) []v1alpha1.RouteSpec {
	var out []v1alpha1.RouteSpec
	for _, e := range entries {
		if e.Enabled {
			out = append(out, e.Route)
		}
	}
	return out
}

// Entries already contain effective policies. A changed cell default should
// leave listeners with explicit, unchanged policies running.
func groupFingerprint(entries []groupEntry) string {
	raw, _ := json.Marshal(entries)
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

// Ready reflects listener lifecycle independently of optional upstream probes.
func (rm *routeManager) Ready() bool {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	if rm.stopped || rm.degraded || (rm.uiStore != nil && rm.uiStore.Degraded()) {
		return false
	}
	for _, g := range rm.groups {
		if g.failed.Load() {
			return false
		}
	}
	return true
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

// routeServer is the serving lifecycle shared by every proxy route type.
type routeServer interface {
	Serve(ctx context.Context) error
	Close() error
}

// run registers srv's shutdown with the group and serves it in the background until the group
// stops.
func (ag *activeGroup) run(
	ctx context.Context,
	logger *slog.Logger,
	r v1alpha1.RouteSpec,
	srv routeServer,
) {
	ag.stops = append(ag.stops, func() { _ = srv.Close() })
	ag.wg.Add(1)
	go func() {
		defer ag.wg.Done()
		defer ag.failed.Store(true)
		if err := srv.Serve(ctx); err != nil {
			logger.Warn("route error", "route", r.Name, "protocol", r.Listen.Protocol, "error", err)
		}
	}()
}

// bindRoute binds a single route's TCP listener on the overlay when the cell has an overlay
// listener, or on bindAddr otherwise.
func (rm *routeManager) bindRoute(
	ctx context.Context,
	bindAddr string,
	r v1alpha1.RouteSpec,
) (net.Listener, error) {
	if rm.overlayLn != nil {
		return rm.bindOverlay(r)
	}
	return proxy.ListenRoute(ctx, bindAddr, r)
}

// newL7RouteLocked builds an L7 route, attaches the shared CrowdSec bouncer for its effective
// sources, and registers its cert info and TLS reload with the group.
func (rm *routeManager) newL7RouteLocked(
	cfg *v1alpha1.Cell,
	ag *activeGroup,
	key routeGroupKey,
	r v1alpha1.RouteSpec,
	bindAddr string,
	effSources *v1alpha1.SourcePolicy,
) (*proxy.L7Route, error) {
	l7, err := proxy.NewL7RouteWithOIDCClients(
		cfg.Metadata.Name,
		r,
		bindAddr,
		rm.stateDir,
		effSources,
		rm.dialer,
		rm.resolver,
		rm.oidcClients,
		rm.auditor,
		rm.collector,
		rm.tp,
		rm.logger,
	)
	if err != nil {
		return nil, err
	}
	if effSources != nil {
		b, err := rm.getOrCreateBouncerLocked(key, effSources.CrowdSec)
		if err != nil {
			_ = l7.Close()
			return nil, fmt.Errorf("route %q: %w", r.Name, err)
		}
		if b != nil {
			l7.SetCrowdSecBouncer(b, effSources.CrowdSec.FailClosed)
		}
	}
	if ag.certInfo == nil {
		ag.certInfo = make(map[string]func() *tlsutil.CertInfo)
	}
	ag.certInfo[r.Name] = l7.CertInfo
	ag.reloads = append(ag.reloads, func() error {
		if err := l7.ReloadTLS(); err != nil {
			rm.logger.Warn("tls reload failed", "route", r.Name, "error", err)
			return err
		}
		return nil
	})
	return l7, nil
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
	cellName := cfg.Metadata.Name

	switch r.Listen.Protocol {
	case v1alpha1.ProtocolTCP, v1alpha1.ProtocolTLSPassthrough:
		var route interface {
			routeServer
			ListenWith(net.Listener) (net.Addr, error)
		}
		if r.Listen.Protocol == v1alpha1.ProtocolTCP {
			route = proxy.NewTCPRoute(
				cellName, r, bindAddr, effSources,
				rm.dialer, rm.auditor, rm.collector, rm.tp, rm.logger,
			)
		} else {
			route = proxy.NewTLSPassthroughRoute(
				cellName, r, bindAddr, effSources,
				rm.dialer, rm.auditor, rm.collector, rm.tp, rm.logger,
			)
		}
		ln, err := rm.bindRoute(runCtx, bindAddr, r)
		if err != nil {
			return err
		}
		if _, err := route.ListenWith(ln); err != nil {
			return err
		}
		ag.run(runCtx, rm.logger, r, route)

	case v1alpha1.ProtocolUDP:
		udpRoute, err := proxy.NewUDPRoute(
			cellName, r, bindAddr, effSources,
			rm.dialer, rm.auditor, rm.collector, rm.tp, rm.logger,
		)
		if err != nil {
			return err
		}
		if _, err := udpRoute.Listen(runCtx); err != nil {
			return err
		}
		ag.run(runCtx, rm.logger, r, udpRoute)

	case v1alpha1.ProtocolHTTP, v1alpha1.ProtocolHTTPS, v1alpha1.ProtocolGRPC:
		l7, err := rm.newL7RouteLocked(cfg, ag, key, r, bindAddr, effSources)
		if err != nil {
			return err
		}
		ln, err := rm.bindRoute(runCtx, bindAddr, r)
		if err == nil {
			_, err = l7.ListenWith(runCtx, ln)
		}
		if err != nil {
			_ = l7.Close()
			return err
		}
		ag.run(runCtx, rm.logger, r, l7)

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

// routeGuard builds a shared-port route's own source CIDR allowlist and, for overlayIdentity
// inbound auth, its overlay identity authorizer. The shared listener only enforces the union of
// sibling policies, so each route re-checks its own after dispatch.
func routeGuard(
	r v1alpha1.RouteSpec,
	effSources *v1alpha1.SourcePolicy,
) (*source.Allowlist, *auth.OverlayIdentityAuthorizer, error) {
	allow, err := source.ParseAllowlist(effSources.CIDRs)
	if err != nil {
		return nil, nil, fmt.Errorf("route %q sources: %w", r.Name, err)
	}
	if r.Auth.Inbound.Mode != v1alpha1.InboundAuthOverlayIdentity {
		return allow, nil, nil
	}
	authz, err := auth.NewOverlayIdentityAuthorizer(r.Auth.Inbound.OverlayIdentity)
	if err != nil {
		return nil, nil, fmt.Errorf("route %q overlayIdentity: %w", r.Name, err)
	}
	return allow, authz, nil
}

// listenSharedLocked binds a shared port (on the overlay when present) and wraps it with the
// union of the enabled routes' source/PROXY policies.
func (rm *routeManager) listenSharedLocked(
	ctx context.Context,
	cfg *v1alpha1.Cell,
	key routeGroupKey,
	enabledRoutes []v1alpha1.RouteSpec,
) (net.Listener, error) {
	unionSources, err := unionGroupSources(enabledRoutes, cfg.Spec.Sources)
	if err != nil {
		return nil, err
	}
	var rawLn net.Listener
	if rm.overlayLn != nil {
		rawLn, err = rm.bindOverlayShared(key.port, enabledRoutes)
	} else {
		var lc net.ListenConfig
		rawLn, err = lc.Listen(ctx, "tcp", net.JoinHostPort(key.bindAddr, strconv.Itoa(key.port)))
	}
	if err != nil {
		return nil, err
	}
	wrapped, err := source.WrapListener(rawLn, unionSources)
	if err != nil {
		_ = rawLn.Close()
		return nil, err
	}
	return wrapped, nil
}

func (rm *routeManager) startSharedSNILocked(
	runCtx context.Context,
	cfg *v1alpha1.Cell,
	ag *activeGroup,
	key routeGroupKey,
	entries []groupEntry,
) error {
	closeConn := func(_ context.Context, conn net.Conn) { _ = conn.Close() }
	handlers := make(map[string]proxy.SNIRouteHandler)
	for _, entry := range entries {
		r := entry.Route
		if !entry.Enabled {
			for _, sni := range r.Listen.SNI {
				handlers[sni] = closeConn
			}
			continue
		}
		effSources := r.EffectiveSources(cfg.Spec.Sources)
		allow, overlayAuthz, err := routeGuard(r, effSources)
		if err != nil {
			return err
		}
		sniRoute := proxy.NewTLSPassthroughRoute(
			cfg.Metadata.Name, r, key.bindAddr, effSources,
			rm.dialer, rm.auditor, rm.collector, rm.tp, rm.logger,
		)
		guarded := func(ctx context.Context, conn net.Conn) {
			ip, ok := source.AddrIP(conn.RemoteAddr())
			if !ok || !allow.Contains(ip) {
				_ = conn.Close()
				return
			}
			if overlayAuthz != nil {
				if _, err := overlayAuthz.Authorize(proxy.OverlayPeerFromConn(conn)); err != nil {
					_ = conn.Close()
					return
				}
			}
			sniRoute.HandleConn(ctx, conn)
		}
		for _, sni := range r.Listen.SNI {
			handlers[sni] = guarded
		}
	}
	sniMux := proxy.NewSNIMux(handlers)

	ln, err := rm.listenSharedLocked(runCtx, cfg, key, enabledRoutes(entries))
	if err != nil {
		return err
	}
	ag.stops = append(ag.stops, func() { _ = ln.Close() })
	logger := rm.logger.With("port", key.port, "protocol", key.protocol)
	ag.wg.Add(1)
	go func() {
		defer ag.wg.Done()
		defer ag.failed.Store(true)
		proxy.ServeConns(runCtx, ln, sharedSNIMaxConns, logger, sniMux.Dispatch)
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

	for _, entry := range entries {
		r := entry.Route
		reject := func(w http.ResponseWriter, req *http.Request, reason string, status int) {
			rm.auditor.Log(
				audit.Event{
					Cell:        cfg.Metadata.Name,
					Route:       r.Name,
					Source:      req.RemoteAddr,
					Method:      req.Method,
					Path:        req.URL.Path,
					Status:      status,
					CloseReason: reason,
				},
			)
			http.Error(w, reason, status)
		}
		paths := r.Listen.Paths
		if len(paths) == 0 {
			paths = []string{"/"}
		}
		addRoutes := func(h http.Handler) {
			for _, host := range r.Listen.Hosts {
				for _, p := range paths {
					hostPathRoutes = append(hostPathRoutes, proxy.HostPathRoute{
						Host:    host,
						Path:    p,
						Handler: h,
					})
				}
			}
		}
		if !entry.Enabled {
			// Keep disabled routes registered as explicit deny handlers so disabling a protected
			// sub-path never falls through to a broader catch-all sibling route.
			addRoutes(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				reject(w, req, "route disabled", http.StatusServiceUnavailable)
			}))
			continue
		}
		effSources := r.EffectiveSources(cfg.Spec.Sources)
		allow, overlayAuthz, err := routeGuard(r, effSources)
		if err != nil {
			cleanupAll()
			return err
		}
		l7, err := rm.newL7RouteLocked(cfg, ag, key, r, key.bindAddr, effSources)
		if err != nil {
			cleanupAll()
			return err
		}
		built = append(built, l7)
		h, closeIdle := l7.BuildHandler(runCtx, 0)
		cleanups = append(cleanups, closeIdle)

		// Enforce per-route source CIDR allowlist and overlay identity after Host/Path dispatch.
		addRoutes(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			ip, ok := source.AddrStringIP(req.RemoteAddr)
			if !ok || !allow.Contains(ip) {
				reject(w, req, "forbidden", http.StatusForbidden)
				return
			}
			if overlayAuthz != nil {
				peer := auth.OverlayPeerFromContext(req.Context())
				ident, err := overlayAuthz.Authorize(peer)
				if err != nil {
					reject(w, req, "unauthorized", http.StatusUnauthorized)
					return
				}
				req = req.WithContext(
					auth.WithPrincipal(req.Context(), proxy.OverlayPrincipal(ident, peer)),
				)
			}
			h.ServeHTTP(w, req)
		}))

		rtTLS := l7.BuildTLSConfig()
		if rtTLS == nil {
			continue
		}
		if defaultTLS == nil {
			defaultTLS = rtTLS
		}
		for _, host := range r.Listen.Hosts {
			if normH := proxy.NormalizeHost(host); normH != "" {
				if _, exists := tlsByHost[normH]; !exists {
					tlsByHost[normH] = rtTLS
				}
			}
		}
	}

	ln, err := rm.listenSharedLocked(runCtx, cfg, key, enabledRoutes(entries))
	if err != nil {
		cleanupAll()
		return err
	}
	if defaultTLS != nil {
		parentTLS := defaultTLS.Clone()
		parentTLS.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if cfg, ok := tlsByHost[proxy.NormalizeHost(hello.ServerName)]; ok {
				return cfg, nil
			}
			return defaultTLS, nil
		}
		ln = tls.NewListener(ln, parentTLS)
	}

	srv := proxy.NewHTTPServer(runCtx, proxy.NewHostPathMux(hostPathRoutes), 2*time.Minute, 0)
	ag.stops = append(ag.stops, func() {
		sCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := srv.Shutdown(sCtx); err != nil {
			_ = srv.Close()
		}
		cleanupAll()
	})

	ag.wg.Add(1)
	go func() {
		defer ag.wg.Done()
		defer ag.failed.Store(true)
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
