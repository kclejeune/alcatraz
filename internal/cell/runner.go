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
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/audit"
	"github.com/kclejeune/alcatraz/internal/auth"
	"github.com/kclejeune/alcatraz/internal/driver"
	"github.com/kclejeune/alcatraz/internal/egress"
	"github.com/kclejeune/alcatraz/internal/httpserver"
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
	EgressCanaries      []string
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
	return nil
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
		if err := egress.ProbeEgress(ctx, opts.EgressCanaries); err != nil {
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
		shutdownDriver(drv, mode, mode == v1alpha1.LifecycleEphemeral, logger)
		return nil
	}

	cellBindAddr := cfg.DefaultAddress()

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

	// spawn runs a background HTTP server until stop is called at shutdown.
	spawn := func(name string, serve func() error, stop func()) {
		listeners = append(listeners, stop)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := serve(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Warn(name+" server error", "error", err)
			}
		}()
	}

	var listenerReady atomic.Bool
	var rm *routeManager
	ready := func() bool { return listenerReady.Load() && rm.Ready() }
	// Start optional health listener.
	if cfg.Spec.Health != nil {
		hSrv, hStop, err := startHealthServer(
			runCtx,
			cfg.Spec.Health,
			cellBindAddr,
			drv,
			ready,
			logger,
		)
		if err != nil {
			return abortStartup(err)
		}
		spawn("health", hSrv, hStop)
	}

	// Start optional dedicated /metrics listener (unset means disabled).
	if cfg.Spec.Metrics != nil {
		mSrv, mStop, err := collector.StartServer(runCtx, cfg.Spec.Metrics, cellBindAddr, logger)
		if err != nil {
			return abortStartup(err)
		}
		spawn("metrics", mSrv, mStop)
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

	oidcClients, err := auth.BuildOIDCClients(cfg.Spec.OIDCClients, resolver, nil)
	if err != nil {
		return abortStartup(fmt.Errorf("init oidc clients: %w", err))
	}

	prober := newUpstreamProber(cfg.Metadata.Name, dialer, collector, logger)
	rm = &routeManager{
		cfg:          cfg,
		cellBindAddr: cellBindAddr,
		stateDir:     opts.StateDir,
		dialer:       dialer,
		overlayLn:    overlayLn,
		resolver:     resolver,
		oidcClients:  oidcClients,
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
	listenerReady.Store(true)
	listeners = append(listeners, rm.StopAll)

	cellName := cfg.Metadata.Name
	var uiSrv *ui.Server
	var reloadMu sync.Mutex
	reloadAll := func() error {
		reloadMu.Lock()
		defer reloadMu.Unlock()

		if opts.ConfigPath == "" {
			return refreshCertificates(rm.ReloadTLS, uiSrv, false)
		}
		newCfg, err := v1alpha1.LoadFile(opts.ConfigPath)
		if err != nil {
			return fmt.Errorf("%w: %w", ui.ErrManifestRejected, err)
		}
		if fields := RestartFields(cfg, newCfg); len(fields) > 0 {
			return fmt.Errorf("%w: %s", ui.ErrRestartRequired, strings.Join(fields, ", "))
		}
		if err := rm.ReloadConfig(runCtx, newCfg, func() {
			if uiSrv != nil {
				uiSrv.UpdateConfig(newCfg)
			}
		}); err != nil {
			return fmt.Errorf("reconcile reloaded routes: %w", err)
		}
		cfg = newCfg
		logger.Info("hot-reloaded declarative routes and policies")
		return refreshCertificates(rm.ReloadTLS, uiSrv, true)
	}
	if uiStore != nil {
		uiStore.SetOnApply(func(cand ui.State) error {
			return rm.ReconcileState(runCtx, cand)
		})
		uiSrv = ui.NewServer(cfg, drv, uiStore, auditor, reloadAll, logger)
		source := "none"
		if deadline != nil {
			source = "deadline.json"
			if opts.StateDir == "" {
				source = "memory"
			}
			if opts.ExpiresAt != nil {
				source = "--expires-at"
			}
		}
		uiSrv.SetRuntime(ready, deadline, source)
		uiSrv.SetProbeStatus(prober.Status)
		uiSrv.SetRouteStats(collector.RouteStats)
		uiSrv.SetCertInfo(rm.CertInfo)
		uiSrv.SetOIDCClients(oidcClients)
		serveUI, stopUI, err := uiSrv.Start(runCtx, cellBindAddr, opts.StateDir, resolver)
		if err != nil {
			return abortStartup(err)
		}
		spawn("admin UI", serveUI, stopUI)
	}

	var localGeneration uint64
	// Watch SIGHUP for live TLS cert reload + declarative route/source/ACL hot-reload.
	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	defer signal.Stop(sighup)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-sighup:
				err := reloadAll()
				if err == nil || errors.Is(err, ui.ErrCertificateRefresh) {
					localGeneration++
				}
				generation := localGeneration
				if uiSrv != nil {
					generation = uiSrv.Generation()
				}
				status := http.StatusOK
				if err != nil {
					status = http.StatusInternalServerError
					logger.Warn("sighup reload failed", "error", err)
				}
				auditor.Log(
					audit.Event{
						Cell:        cellName,
						Action:      "SIGHUP",
						Generation:  generation,
						Status:      status,
						CloseReason: "configuration",
					},
				)
			}
		}
	}()

	<-runCtx.Done()
	listenerReady.Store(false)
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

// Run both refreshes even when a route certificate fails. The manifest
// commit, if any, has already advanced the generation.
func refreshCertificates(routes func() error, server *ui.Server, committed bool) error {
	err := routes()
	if server != nil {
		err = errors.Join(err, server.RefreshCertificate())
	}
	if err != nil {
		if committed {
			return errors.Join(ui.ErrCertificateRefresh, err)
		}
		return errors.Join(ui.ErrTLSOnlyRefresh, err)
	}
	if !committed && server != nil {
		server.RecordTLSRefresh()
	}
	return nil
}

func restartSpec(s v1alpha1.CellSpec) v1alpha1.CellSpec {
	enabled := s.IsEnabled()
	s.Enabled = &enabled
	s.Role = s.EffectiveRole()
	if s.Isolation == "" {
		s.Isolation = "default"
	}
	if s.Listen != nil && s.Listen.Address == "" {
		s.Listen = nil
	}
	if s.UI != nil && (s.UI.Mode == "" || s.UI.Mode == v1alpha1.UIModeOff) {
		s.UI = nil
	}
	s.Lifecycle.Mode = s.Lifecycle.EffectiveMode()
	s.Lifecycle.TTL.Duration = s.Lifecycle.EffectiveTTL()
	for _, raw := range []*json.RawMessage{&s.Overlay.Tailscale, &s.Overlay.NetBird, &s.Overlay.WireGuard} {
		var obj map[string]any
		if json.Unmarshal(*raw, &obj) == nil {
			if len(obj) == 0 {
				*raw = nil
			} else {
				*raw, _ = json.Marshal(obj)
			}
		}
	}
	return s
}

// RestartFields treats new spec fields as restart-only until explicitly supported.
func RestartFields(a, b *v1alpha1.Cell) []string {
	var fields []string
	if a.Metadata.Name != b.Metadata.Name || a.Metadata.Namespace != b.Metadata.Namespace {
		fields = append(fields, "metadata")
	}
	lSpec, rSpec := restartSpec(a.Spec), restartSpec(b.Spec)
	left, right := reflect.ValueOf(lSpec), reflect.ValueOf(rSpec)
	for i := 0; i < left.NumField(); i++ {
		f := left.Type().Field(i)
		key, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		switch key {
		case "routes", "sources":
			continue
		case "ui":
			x, y := lSpec.UI, rSpec.UI
			if x != nil && y != nil {
				l, r := *x, *y
				l.ACLs, r.ACLs = nil, nil
				l.AllowedUpstreams, r.AllowedUpstreams = nil, nil
				// Dynamic policy is validated against the full persisted state before publication.
				l.DynamicOIDCClients, r.DynamicOIDCClients = nil, nil
				l.DynamicTrustedHeader, r.DynamicTrustedHeader = nil, nil
				l.AllowUnauthenticatedDynamicRoutes = r.AllowUnauthenticatedDynamicRoutes
				if l.Mode != "" && l.Mode != v1alpha1.UIModeOff && r.Mode != "" &&
					r.Mode != v1alpha1.UIModeOff {
					l.Mode = r.Mode
				}
				if reflect.DeepEqual(l, r) {
					continue
				}
			}
		}
		if !reflect.DeepEqual(left.Field(i).Interface(), right.Field(i).Interface()) {
			fields = append(fields, "spec."+key)
		}
	}
	return fields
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
	ready func() bool,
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
		if ready() && drv.Status().Up {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ready\n"))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("cell not ready\n"))
	})

	srv := httpserver.NewEndpoint(mux)
	logger.Info("health listener started", "addr", rawLn.Addr().String())
	return func() error { return srv.Serve(ln) },
		func() {
			sCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = srv.Shutdown(sCtx)
		},
		nil
}
