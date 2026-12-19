package cellcli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	api "github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/ui"
)

func TestStateRoundTrip(t *testing.T) {
	root := t.TempDir()
	cfg, err := api.LoadFile("../../../examples/quickstart.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Spec.UI = &api.UISpec{
		Mode:    api.UIModeRoutes,
		Port:    9080,
		Sources: cfg.Spec.Sources,
		Auth:    &api.InboundAuthSpec{Mode: api.InboundAuthNone, AllowUnauthenticated: true},
	}
	manifest := filepath.Join(root, "cell.json")
	write := func(file string, data []byte) {
		t.Helper()
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	write(manifest, raw)
	src, dst := filepath.Join(root, "src"), filepath.Join(root, "dst")
	store, err := ui.NewStore(src)
	if err != nil {
		t.Fatal(err)
	}
	route := cfg.Spec.Routes[0]
	route.Name = "other"
	route.Listen.Port = 9191
	if err := store.UpsertDynamicRouteValidated(route, nil); err != nil {
		t.Fatal(err)
	}
	_, err = store.ToggleRouteValidated(
		"status-page",
		func(ui.State) (bool, error) { return true, nil },
	)
	if err != nil {
		t.Fatal(err)
	}
	run := func(action, dir string, extra ...string) ([]byte, error) {
		cmd := newStateCmd()
		cmd.SilenceUsage = true
		cmd.SilenceErrors = true
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SetArgs(append([]string{action, "-c", manifest, "--state-dir", dir}, extra...))
		e := cmd.Execute()
		return buf.Bytes(), e
	}
	data, err := run("export", src)
	if err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(root, "bundle.json")
	write(input, data)
	if _, err = run("import", dst, "--input", input); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(dst); !os.IsNotExist(err) {
		t.Fatal("preview wrote state")
	}
	if _, err = run("import", dst, "--input", input, "--apply"); err != nil {
		t.Fatal(err)
	}
	if _, err = run("import", dst, "--input", input, "--apply"); err == nil {
		t.Fatal("overwrote existing state")
	}
	promoted, err := run("promote", dst)
	if err != nil {
		t.Fatal(err)
	}
	result, err := api.ParseYAML(promoted)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Spec.Routes) != 2 || result.Spec.Routes[0].IsEnabled() {
		t.Fatal(string(promoted))
	}
	entries, err := os.ReadDir(dst)
	if err != nil || len(entries) != 1 || entries[0].Name() != "ui-state.json" {
		t.Fatal("unexpected state files", entries, err)
	}
}

func TestExportMatchers(t *testing.T) {
	cfg, err := api.LoadFile("../../../examples/quickstart.yaml")
	if err != nil {
		t.Fatal(err)
	}
	r := &cfg.Spec.Routes[0]
	r.Listen.Paths = []string{"/one", "/two"}
	r.Listen.Hosts = []string{"one.example", "two.example"}
	for _, render := range []func(*api.Cell, string) string{renderNginxExport, renderTraefikExport, renderCaddyExport} {
		out := render(cfg, "localhost")
		for _, value := range []string{"/one", "/two", "one.example", "two.example"} {
			if !strings.Contains(out, value) {
				t.Fatal(out)
			}
		}
	}
}

func TestPlanSharedListeners(t *testing.T) {
	c, err := api.LoadFile("../../../examples/quickstart.yaml")
	if err != nil {
		t.Fatal(err)
	}
	off := false
	c.Spec.Routes[0].Enabled = &off
	if len(listenerGroups(c)) != 0 {
		t.Fatal("inactive listener included")
	}
	sibling := c.Spec.Routes[0]
	sibling.Name = "active"
	sibling.Enabled = nil
	c.Spec.Routes = append(c.Spec.Routes, sibling)
	if got := listenerGroups(c); len(got["127.0.0.1:8080/http"]) != 2 {
		t.Fatalf("missing shared routes: %v", got)
	}
}

func TestPlanIgnoresInactiveAndPrunedState(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "ui-state.json")
	write := func(path string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	plan := func(path string) string {
		t.Helper()
		cmd := newPlanCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"-c", path, "--state-dir", dir})
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	const example = "../../../examples/quickstart.yaml"
	write(file, []byte("invalid"))
	plan(example)
	cfg, err := api.LoadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Spec.UI = &api.UISpec{
		Mode:    api.UIModeView,
		Port:    9080,
		Sources: cfg.Spec.Sources,
		Auth:    &api.InboundAuthSpec{Mode: api.InboundAuthNone, AllowUnauthenticated: true},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(dir, "cell.json")
	write(manifest, raw)
	saved := []byte(`{"routeToggles":{"removed":true,"status-page":false}}`)
	write(file, saved)
	got := plan(manifest)
	if strings.Contains(got, "removed") || !strings.Contains(got, `"status-page": false`) {
		t.Fatal(got)
	}
	if after, err := os.ReadFile(file); err != nil || !bytes.Equal(after, saved) {
		t.Fatal("plan changed saved state", err)
	}
}

func TestDoctorOfflineInputs(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	run := func(args ...string) (string, error) {
		cmd := newDoctorCmd()
		cmd.SetArgs(append([]string{"--offline"}, args...))
		cmd.SilenceUsage = true
		cmd.SilenceErrors = true
		var out bytes.Buffer
		cmd.SetOut(&out)
		err := cmd.Execute()
		return out.String(), err
	}
	if out, err := run(); err != nil || !strings.Contains(out, "[SKIP] secrets-dir") {
		t.Fatal(out, err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := run("--secrets-dir", dir); err == nil || !strings.Contains(out, "overly broad") {
		t.Fatal(out, err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	if out, err := run(); err == nil || !strings.Contains(out, "overly broad") {
		t.Fatal(out, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := run(
		"--state-dir",
		filepath.Join(dir, "missing"),
	); err == nil ||
		!strings.Contains(out, "no such file") {
		t.Fatal(out, err)
	}
	if out, err := run(); err != nil || !strings.Contains(out, "[PASS] secrets-dir") {
		t.Fatal(out, err)
	}
}

func TestEdgePathBoundariesAndHostCase(t *testing.T) {
	cfg, err := api.LoadFile("../../../examples/quickstart.yaml")
	if err != nil {
		t.Fatal(err)
	}
	r := &cfg.Spec.Routes[0]
	r.Listen.Hosts = []string{"App.Example.com"}
	r.Listen.Paths = []string{"/api/"}
	for _, tc := range []struct {
		render func(*api.Cell, string) string
		want   string
	}{
		{renderCaddyExport, "@p0 path /api /api/*"},
		{renderTraefikExport, "Path(`/api`) || PathPrefix(`/api/`)"},
		{renderNginxExport, "location = /api {"},
	} {
		out := tc.render(cfg, "localhost")
		if !strings.Contains(out, tc.want) {
			t.Fatal(out)
		}
	}
	other := *r
	other.Name = "second"
	other.Listen.Port = 8181
	other.Listen.Hosts = []string{"app.example.com"}
	cfg.Spec.Routes = append(cfg.Spec.Routes, other)
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cell.json")
	if err = os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"caddy", "nginx"} {
		cmd := newExportCmd()
		cmd.SetArgs([]string{target, "-c", path})
		cmd.SilenceUsage = true
		cmd.SilenceErrors = true
		if err = cmd.Execute(); err == nil || !strings.Contains(err.Error(), "shared host") {
			t.Fatal(target, err)
		}
	}
}
