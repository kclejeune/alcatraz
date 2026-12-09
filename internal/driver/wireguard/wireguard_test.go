package wireguard_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/kclejeune/alcatraz/internal/driver/wireguard"
)

func dummyKey() string {
	return base64.StdEncoding.EncodeToString(make([]byte, 32))
}

func TestValidate(t *testing.T) {
	drv := wireguard.New()
	key := dummyKey()

	validCfg, _ := json.Marshal(wireguard.Config{
		Addresses: []string{"10.44.0.2/32"},
		MTU:       1420,
		Peers: []wireguard.PeerConfig{
			{
				PublicKey:  key,
				Endpoint:   "198.51.100.1:51820",
				AllowedIPs: []string{"10.44.0.0/24"},
			},
		},
		Hosts: map[string]string{"nas.lab": "10.44.0.7"},
	})
	if err := drv.Validate(validCfg); err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}

	cases := []struct {
		name    string
		cfg     wireguard.Config
		wantSub string
	}{
		{
			name: "rejects default route 0.0.0.0/0",
			cfg: wireguard.Config{
				Addresses: []string{"10.44.0.2/32"},
				Peers: []wireguard.PeerConfig{
					{PublicKey: key, AllowedIPs: []string{"0.0.0.0/0"}},
				},
			},
			wantSub: "default route",
		},
		{
			name: "rejects default route ::/0",
			cfg: wireguard.Config{
				Addresses: []string{"fd00:44::2/128"},
				Peers: []wireguard.PeerConfig{
					{PublicKey: key, AllowedIPs: []string{"::/0"}},
				},
			},
			wantSub: "default route",
		},
		{
			name: "rejects host outside allowedIPs",
			cfg: wireguard.Config{
				Addresses: []string{"10.44.0.2/32"},
				Peers: []wireguard.PeerConfig{
					{PublicKey: key, AllowedIPs: []string{"10.44.0.0/24"}},
				},
				Hosts: map[string]string{"lan.box": "192.168.1.5"},
			},
			wantSub: "outside all peer allowedIPs",
		},
		{
			name: "requires addresses",
			cfg: wireguard.Config{
				Peers: []wireguard.PeerConfig{
					{PublicKey: key, AllowedIPs: []string{"10.44.0.0/24"}},
				},
			},
			wantSub: "addresses must be non-empty",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(tc.cfg)
			err := drv.Validate(raw)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %v", tc.wantSub, err)
			}
		})
	}
}
