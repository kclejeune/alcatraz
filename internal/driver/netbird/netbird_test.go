package netbird_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kclejeune/alcatraz/internal/driver/netbird"
)

func TestValidate(t *testing.T) {
	drv := netbird.New()

	okCfg, _ := json.Marshal(netbird.Config{
		DeviceName:    "club-nb",
		ManagementURL: "https://api.netbird.io",
		Hosts:         map[string]string{"app.nb": "100.64.1.10"},
	})
	if err := drv.Validate(okCfg); err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}

	badHost, _ := json.Marshal(netbird.Config{
		Hosts: map[string]string{"lan.box": "192.168.1.5"},
	})
	if err := drv.Validate(
		badHost,
	); err == nil ||
		!strings.Contains(err.Error(), "outside NetBird overlay prefix") {
		t.Fatalf("expected outside prefix error, got: %v", err)
	}
}
