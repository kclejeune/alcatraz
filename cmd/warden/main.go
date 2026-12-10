package main

import (
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/warden"
)

var version = "dev"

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
				out, err := yaml.Marshal(warden.BuildDeregisterJob(cell, cfg))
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
			printed := 0
			for _, doc := range docs {
				if doc == nil {
					continue
				}
				if printed > 0 {
					fmt.Println("---")
				}
				out, err := yaml.Marshal(doc)
				if err != nil {
					return err
				}
				_, _ = os.Stdout.Write(out)
				printed++
			}
			return nil
		},
	}
	renderCmd.Flags().StringVarP(&configPath, "config", "c", "", "Path to Cell YAML file")
	renderCmd.Flags().StringVar(&image, "image", warden.DefaultCellImage, "Cell container image")
	renderCmd.Flags().StringVarP(&namespace, "namespace", "n", "", "Target Kubernetes namespace")
	renderCmd.Flags().StringVar(&expiresAt, "expires-at", "", "Optional RFC3339 expiry timestamp")
	renderCmd.Flags().
		BoolVar(&deregister, "deregister-job", false, "Render the persistent-cell deregister Job")

	var (
		kubeconfig string
		namespaces []string
		runImage   string
		resync     time.Duration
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
			return ctrl.Run(ctx)
		},
	}
	runCmd.Flags().
		StringVar(&kubeconfig, "kubeconfig", "", "Path to kubeconfig (defaults to in-cluster config)")
	runCmd.Flags().
		StringSliceVar(&namespaces, "namespaces", nil, "Namespaces to watch (empty watches all namespaces)")
	runCmd.Flags().StringVar(&runImage, "image", warden.DefaultCellImage, "Cell container image")
	runCmd.Flags().DurationVar(&resync, "resync", 30*time.Second, "Reconciliation resync interval")

	root.AddCommand(runCmd, renderCmd, &cobra.Command{
		Use:   "version",
		Short: "Print warden version",
		Run:   func(_ *cobra.Command, _ []string) { fmt.Println(version) },
	})

	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}
