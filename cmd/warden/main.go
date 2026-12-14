package main

import (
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

var version = "dev"

func renderYAML(doc any) ([]byte, error) {
	data, err := warden.DesiredJSON(doc)
	if err != nil {
		return nil, err
	}
	return yaml.JSONToYAML(data)
}

func main() {
	root := &cobra.Command{
		Use:          "warden",
		Short:        "Alcatraz Kubernetes controller and manifest renderer for Cell resources",
		SilenceUsage: true,
	}

	var (
		configPath string
		image      string
		namespace  string
		expiresAt  string
		deregister bool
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
					return err
				}
				exp = &t
			}
			cfg := warden.RenderConfig{
				CellImage: image,
				Namespace: namespace,
				ExpiresAt: exp,
			}
			if deregister {
				if cell.Spec.Lifecycle.EffectiveMode() != v1alpha1.LifecyclePersistent {
					return errors.New("--deregister-job requires persistent mode")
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
			docs := []any{
				plan.NetworkPolicy,
				plan.ConfigMap,
				plan.ServiceAccount,
			}
			if plan.Service != nil {
				docs = append(docs, plan.Service)
			}
			docs = append(docs, plan.Deployment)
			for i, doc := range docs {
				if i > 0 {
					fmt.Println("---")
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
	renderCmd.Flags().StringVarP(&configPath, "config", "c", "", "Path to Cell YAML file")
	renderCmd.Flags().StringVar(&image, "image", warden.DefaultCellImage, "Cell container image")
	renderCmd.Flags().StringVarP(&namespace, "namespace", "n", "", "Target Kubernetes namespace")
	renderCmd.Flags().
		StringVar(&expiresAt, "expires-at", "", "Required RFC3339 deadline for ephemeral cells")
	renderCmd.Flags().
		BoolVar(&deregister, "deregister-job", false, "Render the persistent-cell deregister Job")

	var (
		kubeconfig  string
		namespaces  []string
		runImage    string
		resync      time.Duration
		fleetListen string
	)
	runCmd := &cobra.Command{
		Use:   "run",
		Short: "Run the live warden Kubernetes controller loop",
		RunE: func(cmd *cobra.Command, _ []string) error {
			logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
			ctrl, err := warden.NewController(warden.ControllerOptions{
				Kubeconfig:   kubeconfig,
				Namespaces:   namespaces,
				CellImage:    runImage,
				ResyncPeriod: resync,
				Logger:       logger,
			})
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
			defer stop()

			if fleetListen != "" {
				fleetSrv := fleet.NewServer(ctrl, nil, nil, nil, logger)
				serveFleet, stopFleet, err := fleetSrv.Start(ctx, fleetListen, nil)
				if err != nil {
					return err
				}
				defer stopFleet()
				go func() {
					if err := serveFleet(); err != nil && !errors.Is(err, http.ErrServerClosed) {
						logger.Warn("fleet dashboard error", "error", err)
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
	runCmd.Flags().DurationVar(&resync, "resync", 30*time.Second, "Reconciliation resync interval")
	runCmd.Flags().
		StringVar(&fleetListen, "fleet-listen", "", "Optional address:port to serve the read-only Fleet Dashboard over watched Cell CRs")

	var (
		fleetConfigPath string
		fleetSecretsDir string
	)
	fleetCmd := &cobra.Command{
		Use:   "fleet",
		Short: "Run the standalone read-only multi-cell Fleet Dashboard",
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
			srv := fleet.NewServer(src, cfg.Sources, cfg.Auth, cfg.TLS, logger)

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

	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}
