package wardencli

import (
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/fleet"
	"github.com/kclejeune/alcatraz/internal/secrets"
	"github.com/kclejeune/alcatraz/internal/warden"
)

func renderYAML(doc any) ([]byte, error) {
	data, err := warden.DesiredJSON(doc)
	if err != nil {
		return nil, err
	}
	return yaml.JSONToYAML(data)
}

// NewCommand constructs the `warden` cobra command tree, usable both as the standalone `warden`
// binary root and as the `alcatraz warden` subcommand.
func NewCommand(version string) *cobra.Command {
	root := &cobra.Command{
		Use:          "warden",
		Short:        "Alcatraz Kubernetes controller and manifest renderer for Cell resources",
		SilenceUsage: true,
	}

	var (
		configPath         string
		image              string
		namespace          string
		expiresAt          string
		deregister         bool
		requireImageDigest bool
	)

	renderCmd := &cobra.Command{
		Use:   "render",
		Short: "Render hardened Kubernetes manifests for a Cell YAML resource",
		RunE: func(_ *cobra.Command, _ []string) error {
			if configPath == "" {
				return fmt.Errorf("--config is required")
			}
			cell, err := v1alpha1.LoadFile(configPath)
			if err != nil {
				return err
			}
			var exp *time.Time
			if expiresAt != "" {
				t, err := time.Parse(time.RFC3339, expiresAt)
				if err != nil {
					return fmt.Errorf("invalid --expires-at %q: %w", expiresAt, err)
				}
				exp = &t
			}
			cfg := warden.RenderConfig{
				CellImage:          image,
				Namespace:          namespace,
				ExpiresAt:          exp,
				RequireImageDigest: requireImageDigest,
			}
			if deregister {
				if cfg.RequireImageDigest {
					if err := warden.CheckImageDigest(cfg.CellImage); err != nil {
						return err
					}
				}
				if cell.Spec.Lifecycle.EffectiveMode() != v1alpha1.LifecyclePersistent {
					return fmt.Errorf(
						"--deregister-job is only valid for persistent cells (got %q)",
						cell.Spec.Lifecycle.EffectiveMode(),
					)
				}
				out, err := renderYAML(warden.BuildDeregisterJob(cell, cfg))
				if err != nil {
					return err
				}
				_, _ = os.Stdout.Write(out)
				return nil
			}
			plan, err := warden.BuildPlan(cell, cfg)
			if err != nil {
				return err
			}
			docs := []any{plan.ServiceAccount, plan.ConfigMap, plan.NetworkPolicy}
			if plan.Service != nil {
				docs = append(docs, plan.Service)
			}
			if plan.UIService != nil {
				docs = append(docs, plan.UIService)
			}
			docs = append(docs, plan.Deployment)
			for i, doc := range docs {
				if i > 0 {
					_, _ = os.Stdout.WriteString("---\n")
				}
				out, err := renderYAML(doc)
				if err != nil {
					return err
				}
				_, _ = os.Stdout.Write(out)
			}
			return nil
		},
	}
	renderCmd.Flags().StringVarP(&configPath, "config", "c", "", "Path to Cell YAML resource")
	renderCmd.Flags().StringVar(&image, "image", warden.DefaultCellImage, "Cell container image")
	renderCmd.Flags().
		StringVarP(&namespace, "namespace", "n", "", "Target namespace override (defaults to metadata.namespace)")
	renderCmd.Flags().
		StringVar(&expiresAt, "expires-at", "", "Required RFC3339 deadline for ephemeral cells")
	renderCmd.Flags().
		BoolVar(&deregister, "deregister-job", false, "Render the persistent-cell deregister Job")
	renderCmd.Flags().
		BoolVar(&requireImageDigest, "require-image-digest", false, "Require --image to be pinned by @sha256: digest")

	var (
		kubeconfig         string
		namespaces         []string
		runImage           string
		runRequireDigest   bool
		resync             time.Duration
		fleetListen        string
		runFleetConfigPath string
		runFleetSecretsDir string
	)
	runCmd := &cobra.Command{
		Use:   "run",
		Short: "Run the live Kubernetes Cell controller",
		RunE: func(cmd *cobra.Command, _ []string) error {
			logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
			ctrl, err := warden.NewController(warden.ControllerOptions{
				Kubeconfig:         kubeconfig,
				Namespaces:         namespaces,
				CellImage:          runImage,
				RequireImageDigest: runRequireDigest,
				ResyncPeriod:       resync,
				Logger:             logger,
			})
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
			defer stop()

			if fleetListen != "" || runFleetConfigPath != "" {
				listenAddr := fleetListen
				security := fleet.ListenerSecurity{
					Sources: &v1alpha1.SourcePolicy{CIDRs: []string{"127.0.0.1/32", "::1/128"}},
				}
				var resolver secrets.Resolver
				if runFleetConfigPath != "" {
					cfg, err := fleet.LoadConfig(runFleetConfigPath)
					if err != nil {
						return err
					}
					listenAddr = cmp.Or(fleetListen, cfg.ListenAddr())
					security = cfg.ListenerSecurity
					resolver = secrets.NewFileResolver(runFleetSecretsDir)
				} else if !v1alpha1.IsLoopbackEndpoint(listenAddr) {
					return fmt.Errorf(
						"--fleet-listen %q is non-loopback and requires --fleet-config with sources, authentication, and TLS (or trustedEdge)",
						listenAddr,
					)
				}
				fleetSrv := fleet.NewServer(ctrl, security, logger)
				serveFleet, stopFleet, err := fleetSrv.Start(ctx, listenAddr, resolver)
				if err != nil {
					return err
				}
				defer stopFleet()
				go func() {
					if err := serveFleet(); err != nil && !errors.Is(err, http.ErrServerClosed) {
						logger.Warn("fleet dashboard server error", "error", err)
					}
				}()
			}

			return ctrl.Run(ctx)
		},
	}
	runCmd.Flags().
		StringVar(&kubeconfig, "kubeconfig", "", "Path to kubeconfig (defaults to in-cluster config)")
	runCmd.Flags().
		StringSliceVar(&namespaces, "namespaces", nil, "Namespaces to watch (empty watches all namespaces)")
	runCmd.Flags().StringVar(&runImage, "image", warden.DefaultCellImage, "Cell container image")
	runCmd.Flags().
		BoolVar(&runRequireDigest, "require-image-digest", false, "Require --image to be pinned by @sha256: digest")
	runCmd.Flags().DurationVar(&resync, "resync", 30*time.Second, "Reconciliation resync interval")
	runCmd.Flags().
		StringVar(&fleetListen, "fleet-listen", "", "Optional loopback address:port (or override with --fleet-config) to serve the read-only Fleet Dashboard over watched Cell CRs")
	runCmd.Flags().
		StringVar(&runFleetConfigPath, "fleet-config", "", "Path to fleet YAML config providing sources, auth, and TLS/trustedEdge for the controller-backed Fleet Dashboard")
	runCmd.Flags().
		StringVar(&runFleetSecretsDir, "fleet-secrets-dir", "", "Directory for secret files referenced by --fleet-config")

	var (
		fleetConfigPath string
		fleetSecretsDir string
	)
	fleetCmd := &cobra.Command{
		Use:   "fleet",
		Short: "Serve the read-only multi-cell Fleet Dashboard by polling cell Admin UI APIs",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if fleetConfigPath == "" {
				return fmt.Errorf("--config is required")
			}
			cfg, err := fleet.LoadConfig(fleetConfigPath)
			if err != nil {
				return err
			}
			logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
			resolver := secrets.NewFileResolver(fleetSecretsDir)
			src := fleet.NewPollingSource(cfg.Cells, resolver, nil)
			srv := fleet.NewServer(src, cfg.ListenerSecurity, logger)

			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
			defer stop()
			serveFleet, stopFleet, err := srv.Start(ctx, cfg.ListenAddr(), resolver)
			if err != nil {
				return err
			}
			go func() {
				<-ctx.Done()
				stopFleet()
			}()
			if err := serveFleet(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	fleetCmd.Flags().StringVarP(&fleetConfigPath, "config", "c", "", "Path to fleet YAML config")
	fleetCmd.Flags().StringVar(&fleetSecretsDir, "secrets-dir", "", "Directory for secret files")

	root.AddCommand(runCmd, renderCmd, fleetCmd, &cobra.Command{
		Use:   "version",
		Short: "Print warden version",
		Run:   func(_ *cobra.Command, _ []string) { fmt.Println(version) },
	})

	return root
}
