package cellcli

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"

	api "github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/cell"
	"github.com/kclejeune/alcatraz/internal/ui"
)

func newPlanCmd() *cobra.Command {
	var path, base, dir string
	cmd := &cobra.Command{
		Use:   "plan",
		Short: "Explain effective routes and compare with a previous manifest offline",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(path)
			if err != nil {
				return err
			}
			var old *api.Cell
			if base != "" {
				old, err = loadConfig(base)
				if err != nil {
					return err
				}
			}
			usesStore := func(c *api.Cell) bool {
				return c != nil && c.Spec.IsEnabled() && c.Spec.UI != nil && c.Spec.UI.Mode != "" &&
					c.Spec.UI.Mode != api.UIModeOff
			}
			var saved ui.State
			if usesStore(cfg) || usesStore(old) {
				store, e := ui.NewStore(dir)
				if e != nil {
					return e
				}
				saved = store.Snapshot()
			}
			stateFor := func(c *api.Cell) ui.State {
				if !usesStore(c) {
					return ui.State{}
				}
				return saved.ForManifest(c)
			}
			state := stateFor(cfg)
			effective, err := state.Merged(cfg)
			if err != nil {
				return err
			}
			out := map[string]any{
				"cell":      cfg.Metadata.Name,
				"enabled":   cfg.Spec.IsEnabled(),
				"role":      cfg.Spec.EffectiveRole(),
				"lifecycle": cfg.Spec.Lifecycle.EffectiveMode(),
				"ttl":       cfg.Spec.Lifecycle.EffectiveTTL().String(),
				"listeners": effective.PlanRoutes(),
				"health":    cfg.Spec.Health, "metrics": cfg.Spec.Metrics,
				"deploymentReview": len(state.DynamicRoutes) > 0 || len(state.RouteToggles) > 0,
				"stateDirectory":   dir,
				"references":       effective.References(),
				"overrides":        state.RouteToggles,
				"dynamicRoutes":    state.DynamicRoutes,
			}
			if cfg.Spec.IsEnabled() && dir != "" &&
				cfg.Spec.Lifecycle.EffectiveMode() == api.LifecycleEphemeral {
				raw, e := os.ReadFile(filepath.Join(dir, "deadline.json"))
				if e == nil {
					var d struct{ ExpiresAt time.Time }
					if e = json.Unmarshal(raw, &d); e != nil {
						return e
					}
					out["fileDeadline"] = d.ExpiresAt
					out["expiresWithinHour"] = time.Until(d.ExpiresAt) < time.Hour
				} else if !errors.Is(e, os.ErrNotExist) {
					return e
				}
			}
			if old != nil {
				out["restartFields"] = cell.RestartFields(old, cfg)
				oldEffective, e := stateFor(old).Merged(old)
				if e != nil {
					return e
				}
				a, b := listenerGroups(oldEffective), listenerGroups(effective)
				changed := map[string]bool{}
				for k, v := range a {
					if !reflect.DeepEqual(v, b[k]) {
						changed[k] = true
					}
				}
				for k := range b {
					if _, ok := a[k]; !ok {
						changed[k] = true
					}
				}
				out["changedListeners"] = slices.Sorted(maps.Keys(changed))
				out["deploymentChanged"] = !reflect.DeepEqual(old.Spec, cfg.Spec)
			}
			return writeJSON(cmd, out)
		},
	}
	cmd.Flags().StringVarP(&path, "config", "c", "", "Cell manifest")
	cmd.Flags().StringVar(&base, "against", "", "Previous manifest to compare")
	cmd.Flags().StringVar(&dir, "state-dir", "", "Include persisted UI overrides and file deadline")
	return cmd
}

// Include disabled siblings only when their shared listener is active.
func listenerGroups(c *api.Cell) map[string][]api.RouteSpec {
	groups := make(map[string][]api.RouteSpec)
	if !c.Spec.IsEnabled() {
		return groups
	}
	for _, g := range c.ListenerGroups() {
		if !g.Active {
			continue
		}
		key := net.JoinHostPort(g.Address, strconv.Itoa(g.Port)) + "/" + string(g.Protocol)
		for _, p := range g.Entries {
			groups[key] = append(groups[key], p.Route)
		}
	}
	return groups
}

func writeJSON(cmd *cobra.Command, v any) error {
	e := json.NewEncoder(cmd.OutOrStdout())
	e.SetIndent("", "  ")
	return e.Encode(v)
}

type bundle struct {
	Version string   `json:"version"`
	Cell    string   `json:"cell"`
	State   ui.State `json:"state"`
}

func newStateCmd() *cobra.Command {
	var path, dir, input string
	var apply bool
	var selected []string
	cmd := &cobra.Command{
		Use:   "state <export|import|promote>",
		Short: "Review or restore UI state without copying overlay identity or deadlines",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig(path)
			if err != nil {
				return err
			}
			if dir == "" {
				return errors.New("--state-dir is required")
			}
			store, err := ui.NewStore(dir)
			if err != nil {
				return err
			}
			st := store.Snapshot()
			const version = "alcatraz.kclj.io/ui-state/v1"
			switch args[0] {
			case "export":
				return writeJSON(cmd, bundle{version, cfg.Metadata.Name, st})
			case "import":
				raw, e := os.ReadFile(input)
				if e != nil {
					return e
				}
				var b bundle
				if e = yaml.UnmarshalStrict(raw, &b); e != nil {
					return e
				}
				if b.Version != version || b.Cell != cfg.Metadata.Name {
					return errors.New("bundle version or cell name mismatch")
				}
				if cfg.Spec.UI == nil || cfg.Spec.UI.Mode == "" ||
					cfg.Spec.UI.Mode == api.UIModeOff {
					return errors.New("enable UI before importing")
				}
				merged, e := b.State.Merged(cfg)
				if e != nil {
					return e
				}
				for name := range b.State.RouteToggles {
					if !slices.ContainsFunc(
						merged.Spec.Routes,
						func(r api.RouteSpec) bool { return r.Name == name },
					) {
						return fmt.Errorf("unknown toggle %q", name)
					}
				}
				if !apply {
					return writeJSON(cmd, merged.PlanRoutes())
				}
				if e = os.MkdirAll(dir, 0o700); e != nil {
					return e
				}
				data, e := json.MarshalIndent(b.State, "", "  ")
				if e != nil {
					return e
				}
				tmp, e := os.CreateTemp(dir, ".ui-import-*")
				if e != nil {
					return e
				}
				defer os.Remove(tmp.Name())
				_, e = tmp.Write(data)
				if closeErr := tmp.Close(); e != nil || closeErr != nil {
					return errors.Join(e, closeErr)
				}
				return os.Link(tmp.Name(), filepath.Join(dir, "ui-state.json"))
			case "promote":
				if len(selected) > 0 {
					st.DynamicRoutes = slices.DeleteFunc(
						st.DynamicRoutes,
						func(r api.RouteSpec) bool { return !slices.Contains(selected, r.Name) },
					)
					maps.DeleteFunc(
						st.RouteToggles,
						func(name string, _ bool) bool { return !slices.Contains(selected, name) },
					)
					for _, name := range selected {
						if _, ok := st.RouteToggles[name]; !ok &&
							!slices.ContainsFunc(
								st.DynamicRoutes,
								func(r api.RouteSpec) bool { return r.Name == name },
							) {
							return fmt.Errorf("no UI change for %q", name)
						}
					}
				}
				merged, e := st.Merged(cfg)
				if e != nil {
					return e
				}
				doc := struct {
					APIVersion string         `json:"apiVersion"`
					Kind       string         `json:"kind"`
					Metadata   api.ObjectMeta `json:"metadata"`
					Spec       api.CellSpec   `json:"spec"`
				}{merged.APIVersion, merged.Kind, merged.Metadata, merged.Spec}
				data, e := yaml.Marshal(doc)
				if e != nil {
					return e
				}
				_, e = cmd.OutOrStdout().Write(data)
				return e
			default:
				return errors.New("expected export, import or promote")
			}
		},
	}
	cmd.Flags().StringVarP(&path, "config", "c", "", "Cell manifest")
	cmd.Flags().StringVar(&dir, "state-dir", "", "Offline cell state directory")
	cmd.Flags().StringVar(&input, "input", "", "Bundle to preview or import")
	cmd.Flags().StringSliceVar(&selected, "route", nil, "Promote selected routes only")
	cmd.Flags().BoolVar(&apply, "apply", false, "Install into an empty UI store on a stopped cell")
	return cmd
}
