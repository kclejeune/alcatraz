package tailscale

import (
	"encoding/json"
	"testing"

	"tailscale.com/ipn"

	"github.com/kclejeune/alcatraz/internal/driver"
)

func TestIPNStoreAdapter_EnforcesProtectivePrefsOnReadAndWrite(t *testing.T) {
	mem := driver.NewMemoryStore()
	stale := map[string]any{
		"ControlURL":             "https://controlplane.tailscale.com",
		"ShieldsUp":              false,
		"RouteAll":               true,
		"ExitNodeID":             "node-exit-1",
		"ExitNodeIP":             "100.64.0.99",
		"AutoExitNode":           "any",
		"ExitNodeAllowLANAccess": true,
		"AdvertiseRoutes":        []string{"10.0.0.0/8"},
		"Hostname":               "persisted-cell",
	}
	raw, err := json.Marshal(stale)
	if err != nil {
		t.Fatal(err)
	}
	if err := mem.Set("profile-1234", raw); err != nil {
		t.Fatal(err)
	}

	// Dialer cell (allowInbound=false) must force ShieldsUp=true and strip routes/exit nodes.
	dialerAdapter := &ipnStoreAdapter{store: mem, allowInbound: false}
	gotBytes, err := dialerAdapter.ReadState(ipn.StateKey("profile-1234"))
	if err != nil {
		t.Fatalf("ReadState: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(gotBytes, &got); err != nil {
		t.Fatal(err)
	}
	if got["ShieldsUp"] != true {
		t.Fatalf("expected ShieldsUp=true, got %v", got["ShieldsUp"])
	}
	if got["RouteAll"] != false {
		t.Fatalf("expected RouteAll=false, got %v", got["RouteAll"])
	}
	if got["ExitNodeID"] != "" {
		t.Fatalf("expected empty ExitNodeID, got %v", got["ExitNodeID"])
	}
	if _, exists := got["ExitNodeIP"]; exists {
		t.Fatalf("expected ExitNodeIP deleted, got %v", got["ExitNodeIP"])
	}
	if _, exists := got["AutoExitNode"]; exists {
		t.Fatalf("expected AutoExitNode deleted, got %v", got["AutoExitNode"])
	}
	if _, exists := got["AdvertiseRoutes"]; exists {
		t.Fatalf("expected AdvertiseRoutes deleted, got %v", got["AdvertiseRoutes"])
	}
	if got["Hostname"] != "persisted-cell" {
		t.Fatalf("expected Hostname preserved, got %v", got["Hostname"])
	}

	// Overlay-listener cell (allowInbound=true) keeps ShieldsUp=false while still clearing
	// RouteAll/ExitNode.
	listenerAdapter := &ipnStoreAdapter{store: mem, allowInbound: true}
	if err := listenerAdapter.WriteState(ipn.StateKey("profile-5678"), raw); err != nil {
		t.Fatalf("WriteState: %v", err)
	}
	gotListenerBytes, err := listenerAdapter.ReadState(ipn.StateKey("profile-5678"))
	if err != nil {
		t.Fatal(err)
	}
	var gotListener map[string]any
	if err := json.Unmarshal(gotListenerBytes, &gotListener); err != nil {
		t.Fatal(err)
	}
	if gotListener["ShieldsUp"] != false {
		t.Fatalf("expected ShieldsUp=false for overlay-listener, got %v", gotListener["ShieldsUp"])
	}
	if gotListener["RouteAll"] != false {
		t.Fatalf("expected RouteAll=false for overlay-listener, got %v", gotListener["RouteAll"])
	}

	// Non-profile keys (e.g. machine key) must pass through untouched.
	opaque := []byte(`{"PrivateKey":"secret"}`)
	if err := dialerAdapter.WriteState(ipn.MachineKeyStateKey, opaque); err != nil {
		t.Fatal(err)
	}
	roundTrip, err := dialerAdapter.ReadState(ipn.MachineKeyStateKey)
	if err != nil || string(roundTrip) != string(opaque) {
		t.Fatalf("expected machine key untouched, got %q err=%v", string(roundTrip), err)
	}
}
