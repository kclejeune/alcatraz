package netbird_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/kclejeune/alcatraz/internal/driver"
	"github.com/kclejeune/alcatraz/internal/driver/conformance"
	"github.com/kclejeune/alcatraz/internal/driver/netbird"
)

// TestNetBirdConformance runs the shared driver conformance suite against a self-hosted
// NetBird stack when ALCATRAZ_NETBIRD_URL, ALCATRAZ_NETBIRD_SETUPKEY, and
// ALCATRAZ_NETBIRD_ECHO_HOST are set.
func TestNetBirdConformance(t *testing.T) {
	mgmtURL := os.Getenv("ALCATRAZ_NETBIRD_URL")
	setupKey := os.Getenv("ALCATRAZ_NETBIRD_SETUPKEY")
	echoHost := os.Getenv("ALCATRAZ_NETBIRD_ECHO_HOST")
	if mgmtURL == "" || setupKey == "" || echoHost == "" {
		t.Skip(
			"set ALCATRAZ_NETBIRD_URL, ALCATRAZ_NETBIRD_SETUPKEY, and ALCATRAZ_NETBIRD_ECHO_HOST to run NetBird conformance",
		)
	}

	cfgBytes, _ := json.Marshal(netbird.Config{
		ManagementURL: mgmtURL,
		DeviceName:    "alcatraz-nb-conformance",
	})

	conformance.Run(t, conformance.SuiteConfig{
		NewDriver:    func() driver.Driver { return netbird.New() },
		DriverConfig: cfgBytes,
		Credentials:  driver.Credentials{Raw: []byte(setupKey), Ephemeral: true},
		EchoHost:     echoHost,
		EchoPort:     9000,
		OutsideIP:    "169.254.169.254",
	})
}
