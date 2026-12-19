package cellcli

import (
	"context"
	"crypto/x509"
	"encoding/pem"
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
		configPath       string
		secretsDir       string
		canaries         []string
		offline, machine bool
		stateDir         string
	)
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Run pre-flight config, secret permission, and DMZ egress isolation checks",
		RunE: func(cmd *cobra.Command, _ []string) error {
			failed := false
			var checks []map[string]string
			finish := func() error {
				if machine {
					if e := writeJSON(cmd, checks); e != nil {
						return e
					}
				}
				if failed {
					return fmt.Errorf("doctor found one or more failing checks")
				}
				return nil
			}
			report := func(ok bool, name, detail string) {
				status := "PASS"
				if !ok {
					status = "FAIL"
					failed = true
				}
				if strings.HasPrefix(detail, "skipped") {
					status = "SKIP"
				}
				if machine {
					checks = append(
						checks,
						map[string]string{"status": status, "field": name, "detail": detail},
					)
				} else {
					fmt.Fprintf(cmd.OutOrStdout(), "[%s] %-22s %s\n", status, name, detail)
				}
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
			var refs []v1alpha1.Reference
			if cfg != nil {
				refs = cfg.References()
				for _, item := range refs {
					ref := item.Secret
					data, err := resolver.Resolve(ref)
					label := filepath.Join(ref.Name, ref.Key)
					if err != nil || len(data) == 0 {
						report(false, item.Field, "missing or empty "+label)
						continue
					}
					if strings.HasSuffix(item.Field, "certRef") ||
						strings.HasSuffix(item.Field, "caRef") {
						block, _ := pem.Decode(data)
						if block == nil {
							report(false, item.Field, "invalid PEM "+label)
							continue
						}
						cert, e := x509.ParseCertificate(block.Bytes)
						if e != nil {
							report(false, item.Field, "invalid certificate "+label)
							continue
						}
						now := time.Now()
						report(
							!now.Before(cert.NotBefore) && now.Before(cert.NotAfter),
							item.Field,
							label+" valid "+cert.NotBefore.Format(
								time.RFC3339,
							)+" to "+cert.NotAfter.Format(
								time.RFC3339,
							),
						)
					} else {
						report(true, item.Field, label)
					}
				}
			} else {
				report(true, "references", "skipped without valid config")
			}
			if stateDir != "" {
				tmp, e := os.CreateTemp(stateDir, ".doctor-*")
				if e == nil {
					e = tmp.Close()
					if removeErr := os.Remove(tmp.Name()); e == nil {
						e = removeErr
					}
				}
				if e != nil {
					report(false, "state-writable", e.Error())
				} else {
					report(true, "state-writable", stateDir)
				}
			} else {
				report(true, "state-writable", "skipped without --state-dir")
			}
			dir := filepath.Clean(resolver.Directory())
			if secretsDir == "" && os.Getenv("CREDENTIALS_DIRECTORY") == "" && len(refs) == 0 {
				report(true, "secrets-dir", "skipped without references or a configured directory")
			} else {
				ok, detail := checkSecretsDir(dir)
				report(ok, "secrets-dir", detail)
			}
			if offline {
				report(true, "egress-canary", "skipped in offline mode")
				return finish()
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

			return finish()
		},
	}
	cmd.Flags().
		BoolVar(&offline, "offline", false, "Check local inputs only, without network calls")
	cmd.Flags().BoolVar(&machine, "json", false, "Emit machine-readable checks")
	cmd.Flags().
		StringVar(&stateDir, "state-dir", "", "Check an existing state directory for write access")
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

// Projected volumes use a shared mount point. Validate its type and resolve
// each requested file above, without requiring private-directory permissions.
func checkSecretsDir(dir string) (bool, string) {
	info, err := os.Stat(dir)
	if err != nil {
		return false, err.Error()
	}
	if !info.IsDir() {
		err = fmt.Errorf("%s is not a directory", dir)
		return false, err.Error()
	}
	mode := info.Mode().Perm()
	if dir != "/run/secrets" && mode&0o077 != 0 {
		err = fmt.Errorf("%s has overly broad mode %o (expected 0700 or stricter)", dir, mode)
		return false, err.Error()
	}
	return true, fmt.Sprintf("%s mode %o", dir, mode)
}
