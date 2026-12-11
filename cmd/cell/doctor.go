package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/cell"
	"github.com/kclejeune/alcatraz/internal/secrets"
)

func newDoctorCmd() *cobra.Command {
	var (
		configPath string
		secretsDir string
		canaries   []string
	)
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Run pre-flight config, secret permission, and DMZ egress isolation checks",
		RunE: func(cmd *cobra.Command, _ []string) error {
			failed := false
			report := func(ok bool, name, detail string) {
				status := "PASS"
				if !ok {
					status = "FAIL"
					failed = true
				}
				fmt.Printf("[%s] %-22s %s\n", status, name, detail)
			}

			// 1. Validate Cell manifest + driver config.
			var cfg *v1alpha1.Cell
			if configPath != "" {
				var err error
				cfg, err = v1alpha1.LoadFile(configPath)
				if err != nil {
					report(false, "config", err.Error())
				} else if err := cell.ValidateWithDriver(cfg); err != nil {
					report(false, "config", err.Error())
				} else {
					report(true, "config", fmt.Sprintf("cell %q (%s, role=%s) valid",
						cfg.Metadata.Name, cfg.Spec.Overlay.Driver, cfg.Spec.EffectiveRole()))
				}
			} else {
				report(true, "config", "skipped (--config not set)")
			}

			// 2. Check secrets directory permissions and overlay credential resolution.
			resolver := secrets.NewFileResolver(secretsDir)
			if cfg != nil && cfg.Spec.Overlay.CredentialsRef != nil {
				if _, err := resolver.Resolve(*cfg.Spec.Overlay.CredentialsRef); err != nil {
					report(false, "overlay-secret", err.Error())
				} else {
					report(
						true,
						"overlay-secret",
						fmt.Sprintf("resolved %q", cfg.Spec.Overlay.CredentialsRef.Name),
					)
				}
			}
			if secretsDir != "" {
				if info, err := os.Stat(secretsDir); err != nil {
					report(false, "secrets-dir", err.Error())
				} else if info.Mode().Perm()&0o077 != 0 {
					report(
						false,
						"secrets-dir",
						fmt.Sprintf(
							"%s has overly broad mode %o (expected 0700)",
							filepath.Clean(secretsDir),
							info.Mode().Perm(),
						),
					)
				} else {
					report(
						true,
						"secrets-dir",
						fmt.Sprintf("%s mode %o", filepath.Clean(secretsDir), info.Mode().Perm()),
					)
				}
			}

			// 3. Egress canary checks (cloud metadata + user-supplied trusted LAN/VPC targets).
			targets := []string{"169.254.169.254:80"}
			for _, raw := range canaries {
				for _, t := range strings.Split(raw, ",") {
					t = strings.TrimSpace(t)
					if t != "" {
						targets = append(targets, t)
					}
				}
			}
			// Validate every target first, then dial the valid ones concurrently (a blocked
			// target, the passing case, costs the full timeout) and report in input order.
			type canaryResult struct {
				ok     bool
				detail string
			}
			results := make([]canaryResult, len(targets))
			dialer := &net.Dialer{Timeout: 1500 * time.Millisecond}
			var dialWG sync.WaitGroup
			for i, target := range targets {
				host, portStr, err := net.SplitHostPort(target)
				if err != nil || portStr == "" {
					results[i].detail = fmt.Sprintf(
						"invalid canary target %q (expected ip:port)",
						target,
					)
					continue
				}
				portNum, err := strconv.Atoi(portStr)
				if err != nil || portNum < 1 || portNum > 65535 {
					results[i].detail = fmt.Sprintf(
						"invalid canary port %q (expected 1-65535)",
						portStr,
					)
					continue
				}
				if _, err := netip.ParseAddr(host); err != nil {
					results[i].detail = fmt.Sprintf(
						"invalid canary IP %q (expected ip:port)",
						target,
					)
					continue
				}
				dialWG.Add(1)
				go func() {
					defer dialWG.Done()
					pCtx, cancel := context.WithTimeout(cmd.Context(), 1500*time.Millisecond)
					conn, err := dialer.DialContext(pCtx, "tcp", target)
					cancel()
					switch {
					case err == nil:
						_ = conn.Close()
						results[i].detail = fmt.Sprintf(
							"%s is REACHABLE (DMZ egress firewall missing or misconfigured)",
							target,
						)
					case cmd.Context().Err() != nil:
						results[i].detail = fmt.Sprintf(
							"%s check canceled (%v)", target, cmd.Context().Err(),
						)
					default:
						results[i] = canaryResult{
							ok:     true,
							detail: fmt.Sprintf("%s blocked (%v)", target, err),
						}
					}
				}()
			}
			dialWG.Wait()
			for _, res := range results {
				report(res.ok, "egress-canary", res.detail)
			}

			if failed {
				return fmt.Errorf("doctor found one or more failing checks")
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configPath, "config", "c", "", "Path to Cell YAML configuration file")
	cmd.Flags().StringVar(&secretsDir, "secrets-dir", "", "Directory for secret files")
	cmd.Flags().StringSliceVar(
		&canaries,
		"canary",
		nil,
		"Additional trusted-network ip:port canary target(s) that must be unreachable from this host",
	)
	return cmd
}
