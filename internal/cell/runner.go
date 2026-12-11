package cell

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/audit"
	"github.com/kclejeune/alcatraz/internal/driver"
	"github.com/kclejeune/alcatraz/internal/egress"
	"github.com/kclejeune/alcatraz/internal/lifecycle"
	"github.com/kclejeune/alcatraz/internal/metrics"
	"github.com/kclejeune/alcatraz/internal/secrets"
	"github.com/kclejeune/alcatraz/internal/source"
	"github.com/kclejeune/alcatraz/internal/telemetry"
	"github.com/kclejeune/alcatraz/internal/ui"
)

const shutdownBudget = 10 * time.Second

// Options configures how a cell process runs.
type Options struct {
	ConfigPath          string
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
		ResolveSecret: func(name, key string) ([]byte, error) {
			return resolver.Resolve(v1alpha1.SecretRef{Name: name, Key: key})
		},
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

	logger.Info("bringing up overlay driver", "mode", mode)
	if err := drv.Up(runCtx, cfg.Spec.Overlay.DriverConfig(), creds, store); err != nil {
		return fmt.Errorf("driver up: %w", err)
	}
	if runCtx.Err() != nil {
		if mode == v1alpha1.LifecycleEphemeral && drv.Capabilities().Deregister {
			dCtx, dCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = drv.Deregister(dCtx)
			dCancel()
		}
		_ = drv.Close(context.Background())
		return nil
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

	// Initialize optional Admin UI store before building the route manager so UI toggles and
	// dynamic routes reconcile live against running listeners.
	var uiStore *ui.Store
	if cfg.Spec.UI != nil && cfg.Spec.UI.Mode != "" && cfg.Spec.UI.Mode != v1alpha1.UIModeOff {
		uiStore, err = ui.NewStore(opts.StateDir)
		if err != nil {
			return abortStartup(fmt.Errorf("init ui store: %w", err))
		}
	}

	prober := newUpstreamProber(cfg.Metadata.Name, dialer, collector, logger)
	rm := &routeManager{
		cfg:          cfg,
		cellBindAddr: cellBindAddr,
		stateDir:     opts.StateDir,
		dialer:       dialer,
		overlayLn:    overlayLn,
		resolver:     resolver,
		auditor:      auditor,
		collector:    collector,
		tp:           tp,
		uiStore:      uiStore,
		prober:       prober,
		logger:       logger,
	}

	// Run initial route reconciliation BEFORE starting the Admin UI HTTP server so no UI
	// mutation can race initial startup reconciliation.
	if err := rm.Reconcile(runCtx); err != nil {
		return abortStartup(err)
	}
	listeners = append(listeners, rm.StopAll)

	var uiSrv *ui.Server
	var reloadMu sync.Mutex
	reloadAll := func() error {
		reloadMu.Lock()
		defer reloadMu.Unlock()

		tlsErr := rm.ReloadTLS()
		if opts.ConfigPath == "" {
			return tlsErr
		}
		newCfg, err := v1alpha1.LoadFile(opts.ConfigPath)
		if err != nil {
			return errors.Join(tlsErr, fmt.Errorf("reload config: %w", err))
		}
		if err := ValidateWithDriver(newCfg); err != nil {
			return errors.Join(tlsErr, fmt.Errorf("validate reloaded config: %w", err))
		}
		if !restartOnlyCellEqual(cfg, newCfg) {
			return errors.Join(
				tlsErr,
				errors.New(
					"overlay config, role, default listen address, or Admin UI listener/auth/TLS change requires full restart",
				),
			)
		}
		if err := rm.ReloadConfig(runCtx, newCfg, func() {
			if uiSrv != nil {
				uiSrv.UpdateConfig(newCfg)
			}
		}); err != nil {
			return errors.Join(tlsErr, fmt.Errorf("reconcile reloaded routes: %w", err))
		}
		logger.Info("hot-reloaded declarative routes and policies")
		return tlsErr
	}
	if uiStore != nil {
		uiStore.SetOnApply(func(cand ui.State) error {
			return rm.ReconcileState(runCtx, cand)
		})
		uiSrv = ui.NewServer(cfg, drv, uiStore, auditor, reloadAll, logger)
		uiSrv.SetProbeStatus(prober.Status)
		uiSrv.SetRouteStats(collector.RouteStats)
		uiSrv.SetCertInfo(rm.CertInfo)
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

	// Watch SIGHUP for live TLS cert reload + declarative route/source/ACL hot-reload.
	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	defer signal.Stop(sighup)
	go func() {
		for {
			select {
			case <-runCtx.Done():
				return
			case <-sighup:
				if err := reloadAll(); err != nil {
					logger.Warn("sighup reload failed", "error", err)
				}
			}
		}
	}()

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

func restartOnlyCellEqual(a, b *v1alpha1.Cell) bool {
	if a.Spec.EffectiveRole() != b.Spec.EffectiveRole() {
		return false
	}
	if !restartOnlyUIEqual(a.Spec.UI, b.Spec.UI) {
		return false
	}
	addrA, addrB := "", ""
	if a.Spec.Listen != nil {
		addrA = a.Spec.Listen.Address
	}
	if b.Spec.Listen != nil {
		addrB = b.Spec.Listen.Address
	}
	if addrA != addrB {
		return false
	}
	ovA, _ := json.Marshal(a.Spec.Overlay)
	ovB, _ := json.Marshal(b.Spec.Overlay)
	return string(ovA) == string(ovB)
}

func restartOnlyUIEqual(a, b *v1alpha1.UISpec) bool {
	type uiRestartOnly struct {
		Enabled bool
		Port    int
		Address string
		TLS     *v1alpha1.ListenerTLSConfig
		Auth    *v1alpha1.InboundAuthSpec
		Sources *v1alpha1.SourcePolicy
	}
	proj := func(u *v1alpha1.UISpec) uiRestartOnly {
		if u == nil || u.Mode == "" || u.Mode == v1alpha1.UIModeOff {
			return uiRestartOnly{}
		}
		return uiRestartOnly{
			Enabled: true,
			Port:    u.Port,
			Address: u.Address,
			TLS:     u.TLS,
			Auth:    u.Auth,
			Sources: u.Sources,
		}
	}
	ab, _ := json.Marshal(proj(a))
	bb, _ := json.Marshal(proj(b))
	return string(ab) == string(bb)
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
