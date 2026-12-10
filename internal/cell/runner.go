package cell

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/audit"
	"github.com/kclejeune/alcatraz/internal/auth"
	"github.com/kclejeune/alcatraz/internal/driver"
	"github.com/kclejeune/alcatraz/internal/egress"
	"github.com/kclejeune/alcatraz/internal/lifecycle"
	"github.com/kclejeune/alcatraz/internal/metrics"
	"github.com/kclejeune/alcatraz/internal/proxy"
	"github.com/kclejeune/alcatraz/internal/secrets"
	"github.com/kclejeune/alcatraz/internal/source"
	"github.com/kclejeune/alcatraz/internal/telemetry"
	"github.com/kclejeune/alcatraz/internal/ui"
)

const shutdownBudget = 10 * time.Second

// Options configures how a cell process runs.
type Options struct {
	StateDir            string
	SecretsDir          string
	ExpiresAt           *time.Time
	RequireEgressFilter bool
	Logger              *slog.Logger
	AuditLogger         *audit.Logger
}

// ValidateWithDriver validates both the Cell schema and the driver-specific config block.
func ValidateWithDriver(cfg *v1alpha1.Cell) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	drv, err := driver.New(cfg.Spec.Overlay.Driver)
	if err != nil {
		return err
	}
	if drv.Class() != driver.Userspace {
		return fmt.Errorf(
			"driver %q has class %s; only userspace drivers are supported in the MVP",
			drv.Name(),
			drv.Class(),
		)
	}
	return drv.Validate(cfg.Spec.Overlay.DriverConfig())
}

// Run executes the cell lifecycle until ctx is cancelled or the ephemeral TTL expires.
func Run(ctx context.Context, cfg *v1alpha1.Cell, opts Options) error {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	logger = logger.With("cell", cfg.Metadata.Name, "driver", cfg.Spec.Overlay.Driver)

	auditor := opts.AuditLogger
	if auditor == nil {
		auditor = audit.NewLogger(os.Stdout)
	}

	if err := ValidateWithDriver(cfg); err != nil {
		return err
	}

	if !cfg.Spec.IsEnabled() {
		logger.Info("cell is disabled; exiting cleanly")
		return nil
	}

	if opts.RequireEgressFilter {
		if err := egress.ProbeMetadata(ctx); err != nil {
			return err
		}
	}

	mode := cfg.Spec.Lifecycle.EffectiveMode()
	now := time.Now().UTC()
	deadline, err := lifecycle.ResolveDeadline(
		opts.StateDir,
		mode,
		cfg.Spec.Lifecycle.EffectiveTTL(),
		opts.ExpiresAt,
		now,
	)
	if err != nil {
		return fmt.Errorf("resolve TTL deadline: %w", err)
	}
	if deadline != nil && !now.Before(*deadline) {
		logger.Info(
			"cell TTL already expired; refusing to start driver",
			"expiresAt",
			deadline.Format(time.RFC3339),
		)
		return nil
	}

	resolver := secrets.NewFileResolver(opts.SecretsDir)
	tp, err := telemetry.New(ctx, cfg, resolver)
	if err != nil {
		return fmt.Errorf("init telemetry: %w", err)
	}
	defer func() {
		sCtx, sCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer sCancel()
		if err := tp.Shutdown(sCtx); err != nil {
			logger.Warn("telemetry shutdown failed", "error", err)
		}
	}()

	credBytes, err := resolver.Resolve(*cfg.Spec.Overlay.CredentialsRef)
	if err != nil {
		return fmt.Errorf("resolve overlay credentials: %w", err)
	}

	var store driver.StateStore
	if mode == v1alpha1.LifecycleEphemeral {
		store = driver.NewMemoryStore()
	} else {
		if opts.StateDir == "" {
			return errors.New("persistent cells require --state-dir")
		}
		store, err = driver.NewFileStore(opts.StateDir)
		if err != nil {
			return err
		}
	}

	drv, err := driver.New(cfg.Spec.Overlay.Driver)
	if err != nil {
		return err
	}

	creds := driver.Credentials{
		Raw:          credBytes,
		Ephemeral:    mode == v1alpha1.LifecycleEphemeral,
		AllowInbound: cfg.Spec.EffectiveRole() == v1alpha1.CellRoleOverlayListener,
	}

	logger.Info("bringing up overlay driver", "mode", mode)
	if err := drv.Up(ctx, cfg.Spec.Overlay.DriverConfig(), creds, store); err != nil {
		return fmt.Errorf("driver up: %w", err)
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	var expired atomic.Bool
	if deadline != nil {
		wait := time.Until(*deadline)
		logger.Info(
			"ephemeral TTL active",
			"expiresAt",
			deadline.Format(time.RFC3339),
			"remaining",
			wait.Round(time.Second),
		)
		timer := time.NewTimer(wait)
		defer timer.Stop()
		go func() {
			select {
			case <-timer.C:
				logger.Info("TTL expired; shutting down cell")
				expired.Store(true)
				cancelRun()
			case <-runCtx.Done():
			}
		}()
	}

	cellBindAddr := ""
	if cfg.Spec.Listen != nil {
		cellBindAddr = cfg.Spec.Listen.Address
	}

	dialer := driver.NewDialer(drv)
	collector := metrics.NewCollector(cfg.Metadata.Name, drv)

	var wg sync.WaitGroup
	var listeners []func()

	abortStartup := func(err error) error {
		cancelRun()
		for _, stop := range listeners {
			stop()
		}
		wg.Wait()
		shutdownDriver(drv, mode, mode == v1alpha1.LifecycleEphemeral, logger)
		return err
	}

	// Start optional health listener.
	if cfg.Spec.Health != nil {
		hSrv, hStop, err := startHealthServer(runCtx, cfg.Spec.Health, cellBindAddr, drv, logger)
		if err != nil {
			return abortStartup(err)
		}
		listeners = append(listeners, hStop)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := hSrv(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Warn("health server error", "error", err)
			}
		}()
	}

	// Start optional dedicated /metrics listener (unset means disabled).
	if cfg.Spec.Metrics != nil {
		mSrv, mStop, err := collector.StartServer(runCtx, cfg.Spec.Metrics, cellBindAddr, logger)
		if err != nil {
			return abortStartup(err)
		}
		listeners = append(listeners, mStop)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := mSrv(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Warn("metrics server error", "error", err)
			}
		}()
	}

	// Start optional embedded Admin UI when spec.ui.mode != off.
	var uiStore *ui.Store
	if cfg.Spec.UI != nil && cfg.Spec.UI.Mode != "" && cfg.Spec.UI.Mode != v1alpha1.UIModeOff {
		uiStore, err = ui.NewStore(opts.StateDir)
		if err != nil {
			return abortStartup(fmt.Errorf("init ui store: %w", err))
		}
		uiSrv := ui.NewServer(cfg, drv, uiStore, auditor, func() {
			logger.Info("admin UI triggered reload")
		}, logger)
		serveUI, stopUI, err := uiSrv.Start(runCtx, cellBindAddr, opts.StateDir, resolver)
		if err != nil {
			return abortStartup(err)
		}
		listeners = append(listeners, stopUI)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := serveUI(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Warn("admin UI server error", "error", err)
			}
		}()
	}

	var overlayLn driver.OverlayListener
	if cfg.Spec.EffectiveRole() == v1alpha1.CellRoleOverlayListener {
		var ok bool
		overlayLn, ok = drv.(driver.OverlayListener)
		if !ok {
			return abortStartup(
				fmt.Errorf(
					"driver %q does not implement OverlayListener required for spec.role %q",
					drv.Name(),
					cfg.Spec.EffectiveRole(),
				),
			)
		}
	}

	effectiveRoutes := append([]v1alpha1.RouteSpec(nil), cfg.Spec.Routes...)
	var routeToggles map[string]bool
	if uiStore != nil {
		snap := uiStore.Snapshot()
		routeToggles = snap.RouteToggles
		effectiveRoutes = append(effectiveRoutes, snap.DynamicRoutes...)
	}

	bindOverlay := func(r v1alpha1.RouteSpec) (net.Listener, error) {
		rawLn, err := overlayLn.Listen("tcp", ":"+strconv.Itoa(r.Listen.Port))
		if err != nil {
			return nil, fmt.Errorf(
				"overlay listen :%d for route %q: %w",
				r.Listen.Port,
				r.Name,
				err,
			)
		}
		if r.Auth.Inbound.Mode == v1alpha1.InboundAuthOverlayIdentity {
			wrapped, err := auth.WrapOverlayListener(
				rawLn,
				overlayLn,
				r.Auth.Inbound.OverlayIdentity,
				logger,
			)
			if err != nil {
				_ = rawLn.Close()
				return nil, fmt.Errorf("route %q overlayIdentity listener: %w", r.Name, err)
			}
			return wrapped, nil
		}
		return rawLn, nil
	}

	// Start declared (and UI-managed) routes.
	for _, r := range effectiveRoutes {
		enabled := r.IsEnabled()
		if v, ok := routeToggles[r.Name]; ok {
			enabled = v
		}
		if !enabled {
			logger.Info("skipping disabled route", "route", r.Name)
			continue
		}
		effSources := r.EffectiveSources(cfg.Spec.Sources)
		bindAddr := r.EffectiveAddress(cellBindAddr)

		switch r.Listen.Protocol {
		case v1alpha1.ProtocolTCP:
			tcpRoute := proxy.NewTCPRoute(
				cfg.Metadata.Name,
				r,
				bindAddr,
				effSources,
				dialer,
				auditor,
				collector,
				tp,
				logger,
			)
			if overlayLn != nil {
				ovLn, err := bindOverlay(r)
				if err != nil {
					return abortStartup(err)
				}
				if _, err := tcpRoute.ListenWith(ovLn); err != nil {
					return abortStartup(err)
				}
			} else if _, err := tcpRoute.Listen(runCtx); err != nil {
				return abortStartup(err)
			}
			listeners = append(listeners, func() { _ = tcpRoute.Close() })
			wg.Add(1)
			go func(name string) {
				defer wg.Done()
				if err := tcpRoute.Serve(runCtx); err != nil {
					logger.Warn("tcp route error", "route", name, "error", err)
				}
			}(r.Name)

		case v1alpha1.ProtocolUDP:
			udpRoute, err := proxy.NewUDPRoute(
				cfg.Metadata.Name,
				r,
				bindAddr,
				effSources,
				dialer,
				auditor,
				collector,
				tp,
				logger,
			)
			if err != nil {
				return abortStartup(err)
			}
			if _, err := udpRoute.Listen(runCtx); err != nil {
				return abortStartup(err)
			}
			listeners = append(listeners, func() { _ = udpRoute.Close() })
			wg.Add(1)
			go func(name string) {
				defer wg.Done()
				if err := udpRoute.Serve(runCtx); err != nil {
					logger.Warn("udp route error", "route", name, "error", err)
				}
			}(r.Name)

		case v1alpha1.ProtocolTLSPassthrough:
			sniRoute := proxy.NewTLSPassthroughRoute(
				cfg.Metadata.Name,
				r,
				bindAddr,
				effSources,
				dialer,
				auditor,
				collector,
				tp,
				logger,
			)
			if _, err := sniRoute.Listen(runCtx); err != nil {
				return abortStartup(err)
			}
			listeners = append(listeners, func() { _ = sniRoute.Close() })
			wg.Add(1)
			go func(name string) {
				defer wg.Done()
				if err := sniRoute.Serve(runCtx); err != nil {
					logger.Warn("tls-passthrough route error", "route", name, "error", err)
				}
			}(r.Name)

		case v1alpha1.ProtocolHTTP, v1alpha1.ProtocolHTTPS, v1alpha1.ProtocolGRPC:
			l7Route, err := proxy.NewL7Route(
				cfg.Metadata.Name,
				r,
				bindAddr,
				effSources,
				dialer,
				resolver,
				auditor,
				collector,
				tp,
				logger,
			)
			if err != nil {
				return abortStartup(err)
			}
			if overlayLn != nil {
				ovLn, err := bindOverlay(r)
				if err != nil {
					return abortStartup(err)
				}
				if _, err := l7Route.ListenWith(runCtx, ovLn); err != nil {
					return abortStartup(err)
				}
			} else if _, err := l7Route.Listen(runCtx); err != nil {
				return abortStartup(err)
			}
			listeners = append(listeners, func() { _ = l7Route.Close() })
			wg.Add(1)
			go func(name string) {
				defer wg.Done()
				if err := l7Route.Serve(runCtx); err != nil {
					logger.Warn("l7 route error", "route", name, "error", err)
				}
			}(r.Name)

		default:
			return abortStartup(
				fmt.Errorf("route %q: unsupported protocol %q", r.Name, r.Listen.Protocol),
			)
		}
	}

	<-runCtx.Done()
	for _, stop := range listeners {
		stop()
	}
	wg.Wait()

	// Ephemeral cells always deregister on SIGTERM or TTL expiry.
	// Persistent cells only Close() on SIGTERM so restarts never wipe their identity.
	shouldDeregister := mode == v1alpha1.LifecycleEphemeral || expired.Load()
	shutdownDriver(drv, mode, shouldDeregister, logger)
	return nil
}

// Deregister loads a persistent cell's state, brings up the driver, calls Deregister(), and closes.
func Deregister(ctx context.Context, cfg *v1alpha1.Cell, opts Options) error {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	logger = logger.With("cell", cfg.Metadata.Name, "driver", cfg.Spec.Overlay.Driver)

	if err := ValidateWithDriver(cfg); err != nil {
		return err
	}

	drv, err := driver.New(cfg.Spec.Overlay.Driver)
	if err != nil {
		return err
	}
	if !drv.Capabilities().Deregister {
		logger.Info("driver does not support deregistration; nothing to do")
		return nil
	}
	if opts.StateDir == "" {
		return errors.New("deregister requires --state-dir")
	}

	store, err := driver.NewFileStore(opts.StateDir)
	if err != nil {
		return err
	}

	var credBytes []byte
	if cfg.Spec.Overlay.CredentialsRef != nil {
		resolver := secrets.NewFileResolver(opts.SecretsDir)
		if resolved, err := resolver.Resolve(*cfg.Spec.Overlay.CredentialsRef); err != nil {
			logger.Warn(
				"credentials unavailable during deregister; relying on persisted state",
				"error",
				err,
			)
		} else {
			credBytes = resolved
		}
	}

	upCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	if err := drv.Up(
		upCtx,
		cfg.Spec.Overlay.DriverConfig(),
		driver.Credentials{Raw: credBytes},
		store,
	); err != nil {
		return fmt.Errorf("bring up driver for deregister: %w", err)
	}

	downCtx, downCancel := context.WithTimeout(context.Background(), shutdownBudget)
	defer downCancel()

	if err := drv.Deregister(downCtx); err != nil {
		_ = drv.Close(downCtx)
		return fmt.Errorf("deregister peer: %w", err)
	}
	if err := drv.Close(downCtx); err != nil {
		return fmt.Errorf("close driver after deregister: %w", err)
	}
	logger.Info("peer deregistered cleanly")
	return nil
}

func shutdownDriver(
	drv driver.Driver,
	mode v1alpha1.LifecycleMode,
	deregister bool,
	logger *slog.Logger,
) {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownBudget)
	defer cancel()

	if deregister && drv.Capabilities().Deregister {
		logger.Info("deregistering peer from overlay", "mode", mode)
		if err := drv.Deregister(ctx); err != nil {
			logger.Warn("driver deregister failed", "error", err)
		}
	}
	if err := drv.Close(ctx); err != nil {
		logger.Warn("driver close failed", "error", err)
	}
}

func startHealthServer(
	ctx context.Context,
	ep *v1alpha1.EndpointConfig,
	cellBindAddr string,
	drv driver.Driver,
	logger *slog.Logger,
) (serve func() error, stop func(), err error) {
	addr := net.JoinHostPort(ep.EffectiveAddress(cellBindAddr), strconv.Itoa(ep.Port))
	var lc net.ListenConfig
	rawLn, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen health %s: %w", addr, err)
	}
	ln, err := source.WrapListener(rawLn, ep.Sources)
	if err != nil {
		_ = rawLn.Close()
		return nil, nil, fmt.Errorf("wrap health listener: %w", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if drv.Status().Up {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ready\n"))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("driver not ready\n"))
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	logger.Info("health listener started", "addr", rawLn.Addr().String())
	return func() error { return srv.Serve(ln) },
		func() {
			sCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = srv.Shutdown(sCtx)
		},
		nil
}
