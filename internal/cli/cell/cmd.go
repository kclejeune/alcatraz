package cellcli

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/cell"
	_ "github.com/kclejeune/alcatraz/internal/driver/netbird"
	_ "github.com/kclejeune/alcatraz/internal/driver/tailscale"
	_ "github.com/kclejeune/alcatraz/internal/driver/wireguard"
	"github.com/kclejeune/alcatraz/internal/lifecycle"
)

// NewCommand constructs the `cell` cobra command tree, usable both as the standalone `cell`
// binary root and as the `alcatraz cell` subcommand.
func NewCommand(version string, logger *slog.Logger) *cobra.Command {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	}
	var (
		configPath          string
		stateDir            string
		secretsDir          string
		expiresAtStr        string
		requireEgressFilter bool
		egressCanaries      []string
	)

	runFn := func(cmd *cobra.Command, _ []string) error {
		cfg, err := loadConfig(configPath)
		if err != nil {
			return err
		}
		var expiresAt *time.Time
		if expiresAtStr != "" {
			t, err := time.Parse(time.RFC3339, expiresAtStr)
			if err != nil {
				return fmt.Errorf(
					"invalid --expires-at %q (expected RFC3339): %w",
					expiresAtStr,
					err,
				)
			}
			expiresAt = &t
		}

		ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()

		return cell.Run(ctx, cfg, cell.Options{
			ConfigPath:          configPath,
			StateDir:            stateDir,
			SecretsDir:          secretsDir,
			ExpiresAt:           expiresAt,
			RequireEgressFilter: requireEgressFilter,
			EgressCanaries:      egressCanaries,
			Logger:              logger,
		})
	}

	root := &cobra.Command{
		Use:          "cell",
		Short:        "Alcatraz single-direction userspace overlay proxy",
		SilenceUsage: true,
		RunE:         runFn,
	}

	root.Flags().StringVarP(&configPath, "config", "c", "", "Path to Cell YAML configuration file")
	root.Flags().
		StringVar(&stateDir, "state-dir", "/var/lib/alcatraz", "Directory for persistent state and TTL deadline")
	root.Flags().
		StringVar(&secretsDir, "secrets-dir", "", "Directory for secret files (defaults to $CREDENTIALS_DIRECTORY or /run/secrets)")
	root.Flags().
		StringVar(&expiresAtStr, "expires-at", "", "Override ephemeral TTL deadline (RFC3339)")
	root.Flags().
		BoolVar(&requireEgressFilter, "require-egress-filter", false, "Probe cloud metadata (IPv4/IPv6) and configured canary endpoints at startup and exit if reachable")
	root.Flags().
		StringSliceVar(&egressCanaries, "egress-canary", nil, "Additional host:port targets to probe when --require-egress-filter is enabled (must be unreachable)")

	root.AddCommand(
		newValidateCmd(),
		newDoctorCmd(), newPlanCmd(), newStateCmd(),
		newExportCmd(),
		newDeregisterCmd(logger),
		newRenewCmd(),
		newUpCmd(),
		newVersionCmd(version),
	)
	return root
}

func newValidateCmd() *cobra.Command {
	var configPath string
	cmd := &cobra.Command{
		Use:   "validate",
		Short: "Validate a Cell YAML configuration file",
		RunE: func(_ *cobra.Command, _ []string) error {
			cfg, err := loadConfig(configPath)
			if err != nil {
				return err
			}
			if err := cell.ValidateWithDriver(cfg); err != nil {
				return err
			}
			fmt.Printf("cell %q (%s) is valid\n", cfg.Metadata.Name, cfg.Spec.Overlay.Driver)
			return nil
		},
	}
	cmd.Flags().StringVarP(&configPath, "config", "c", "", "Path to Cell YAML configuration file")
	return cmd
}

func newDeregisterCmd(logger *slog.Logger) *cobra.Command {
	var (
		configPath string
		stateDir   string
		secretsDir string
	)
	cmd := &cobra.Command{
		Use:   "deregister",
		Short: "Load persisted cell state and deregister the peer from its overlay",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(configPath)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
			defer stop()
			return cell.Deregister(ctx, cfg, cell.Options{
				StateDir:   stateDir,
				SecretsDir: secretsDir,
				Logger:     logger,
			})
		},
	}
	cmd.Flags().StringVarP(&configPath, "config", "c", "", "Path to Cell YAML configuration file")
	cmd.Flags().
		StringVar(&stateDir, "state-dir", "/var/lib/alcatraz", "Directory containing persisted cell state")
	cmd.Flags().StringVar(&secretsDir, "secrets-dir", "", "Directory for secret files")
	return cmd
}

func newRenewCmd() *cobra.Command {
	var (
		stateDir string
		ttlStr   string
	)
	cmd := &cobra.Command{
		Use:   "renew",
		Short: "Renew the persisted TTL deadline for an ephemeral cell",
		RunE: func(_ *cobra.Command, _ []string) error {
			ttl, err := time.ParseDuration(ttlStr)
			if err != nil {
				return fmt.Errorf("invalid --ttl %q: %w", ttlStr, err)
			}
			deadline, err := lifecycle.RenewDeadline(stateDir, ttl, time.Now().UTC())
			if err != nil {
				return err
			}
			fmt.Printf(
				"wrote file deadline %s, restart to apply (does not override --expires-at)\n",
				deadline.Format(time.RFC3339),
			)
			return nil
		},
	}
	cmd.Flags().
		StringVar(&stateDir, "state-dir", "/var/lib/alcatraz", "Directory containing persisted TTL deadline")
	cmd.Flags().StringVar(&ttlStr, "ttl", "24h", "New TTL duration (e.g. 8h)")
	return cmd
}

func newUpCmd() *cobra.Command {
	var (
		configPath string
		ttlStr     string
		secretsDir string
	)
	cmd := &cobra.Command{
		Use:   "up",
		Short: "Start an ad-hoc cell as a hardened transient systemd unit in alcatraz.slice",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if configPath == "" {
				return fmt.Errorf("-f/--config is required")
			}
			absCfg, err := filepath.Abs(configPath)
			if err != nil {
				return err
			}
			cfg, err := v1alpha1.LoadFile(absCfg)
			if err != nil {
				return err
			}
			if err := cell.ValidateWithDriver(cfg); err != nil {
				return err
			}
			exe, err := os.Executable()
			if err != nil {
				return err
			}

			unitName := "alcatraz-adhoc-" + cfg.Metadata.Name
			args := []string{
				"--unit=" + unitName,
				"--slice=alcatraz.slice",
				"-p", "DynamicUser=yes",
				"-p", "NoNewPrivileges=yes",
				"-p", "CapabilityBoundingSet=",
				"-p", "ProtectSystem=strict",
				"-p", "PrivateDevices=yes",
				"-p", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
				"-p", "SystemCallFilter=@system-service",
				"-p", "IPAddressDeny=169.254.0.0/16 fe80::/10 100.100.100.200/32 fd00:ec2::254/128",
				"-p", "StateDirectory=alcatraz/" + cfg.Metadata.Name,
				"-p", "Restart=on-failure",
				"--",
				exe,
			}
			if cmd.Root().Name() == "alcatraz" {
				args = append(args, "cell")
			}
			args = append(
				args,
				"--config", absCfg,
				"--state-dir", "/var/lib/alcatraz/"+cfg.Metadata.Name,
				"--require-egress-filter",
			)
			if secretsDir != "" {
				args = append(args, "--secrets-dir", secretsDir)
			}
			if ttlStr != "" {
				d, err := time.ParseDuration(ttlStr)
				if err != nil || d <= 0 {
					return fmt.Errorf("invalid --ttl %q (must be a positive duration)", ttlStr)
				}
				args = append(args, "--expires-at", time.Now().UTC().Add(d).Format(time.RFC3339))
			}

			c := exec.CommandContext(cmd.Context(), "systemd-run", args...)
			c.Stdout = os.Stdout
			c.Stderr = os.Stderr
			return c.Run()
		},
	}
	cmd.Flags().StringVarP(&configPath, "config", "f", "", "Path to Cell YAML configuration file")
	cmd.Flags().StringVar(&ttlStr, "ttl", "", "Override ephemeral TTL duration (e.g. 8h)")
	cmd.Flags().StringVar(&secretsDir, "secrets-dir", "", "Directory for secret files")
	return cmd
}

func newVersionCmd(version string) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print cell version",
		Run: func(_ *cobra.Command, _ []string) {
			fmt.Println(version)
		},
	}
}

// loadConfig loads the Cell manifest at path, requiring --config to be set.
func loadConfig(path string) (*v1alpha1.Cell, error) {
	if path == "" {
		return nil, errors.New("--config is required")
	}
	return v1alpha1.LoadFile(path)
}
