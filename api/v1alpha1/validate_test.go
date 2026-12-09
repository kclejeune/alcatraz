package v1alpha1_test

import (
	"strings"
	"testing"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
)

const validCellYAML = `
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata:
  name: friend-ts
spec:
  enabled: true
  listen: { address: 192.168.50.10 }
  metrics:
    port: 9090
    sources: { cidrs: [192.168.10.5/32] }
  health:
    port: 8081
    sources: { cidrs: [192.168.10.1/32] }
  overlay:
    driver: tailscale
    credentialsRef: { name: friend-ts-authkey, key: authkey }
    tailscale:
      controlURL: https://controlplane.tailscale.com
      hostname: homelab-proxy
      tags: [tag:guest-proxy]
  lifecycle:
    mode: ephemeral
    ttl: 8h
  sources:
    cidrs: [192.168.10.0/24]
    proxyProtocol:
      version: v2
      trustedProxies: [192.168.50.2/32]
  routes:
    - name: photos
      listen:
        port: 8443
        protocol: https
        tls:
          certRef: { name: photos-cert, key: tls.crt }
          keyRef: { name: photos-cert, key: tls.key }
      upstream:
        host: photos.tail1234.ts.net
        port: 443
        tls: { mode: reoriginate, serverName: photos.tail1234.ts.net }
        hostHeader: upstream
      auth:
        inbound:
          mode: trustedHeader
          trustedHeader:
            userHeader: Remote-User
            from:
              mtls:
                caRef: { name: lan-proxy-ca }
                allowedSANs: { dns: [authelia.lan] }
        upstream: { mode: passthrough, stripHeaders: [Proxy-Authorization] }
    - name: nas-ssh
      listen: { port: 2222, protocol: tcp }
      upstream: { host: 100.101.12.4, port: 22 }
      sources: { cidrs: [192.168.10.20/32] }
      auth: { inbound: { mode: none } }
    - name: vault
      listen: { port: 9443, protocol: tls-passthrough, sni: [vault.partner.example] }
      upstream: { host: 100.101.12.5, port: 8200 }
      auth: { inbound: { mode: none } }
`

func TestParseYAML_Valid(t *testing.T) {
	cell, err := v1alpha1.ParseYAML([]byte(validCellYAML))
	if err != nil {
		t.Fatalf("expected valid config, got error: %v", err)
	}
	if cell.Metadata.Name != "friend-ts" {
		t.Fatalf("unexpected name: %q", cell.Metadata.Name)
	}
	if cell.Spec.Lifecycle.EffectiveTTL() != 8*time.Hour {
		t.Fatalf("unexpected ttl: %v", cell.Spec.Lifecycle.EffectiveTTL())
	}
}

func TestValidate_Errors(t *testing.T) {
	cases := []struct {
		name    string
		yaml    string
		wantSub string
	}{
		{
			name: "wrong apiVersion",
			yaml: `
apiVersion: alcatraz.dev/v1alpha1
kind: Cell
metadata: { name: test }
spec:
  overlay: { driver: tailscale, credentialsRef: { name: key } }
  sources: { cidrs: [10.0.0.0/24] }
  routes:
    - name: r1
      listen: { port: 2222, protocol: tcp }
      upstream: { host: 100.64.0.1, port: 22 }
      auth: { inbound: { mode: none } }
`,
			wantSub: "alcatraz.kclj.io/v1alpha1",
		},
		{
			name: "proxyProtocol without trustedProxies",
			yaml: `
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata: { name: test }
spec:
  overlay: { driver: tailscale, credentialsRef: { name: key } }
  sources: { cidrs: [10.0.0.0/24], proxyProtocol: { version: v2 } }
  routes:
    - name: r1
      listen: { port: 2222, protocol: tcp }
      upstream: { host: 100.64.0.1, port: 22 }
      auth: { inbound: { mode: none } }
`,
			wantSub: "trustedProxies must be non-empty",
		},
		{
			name: "tls-passthrough missing sni",
			yaml: `
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata: { name: test }
spec:
  overlay: { driver: tailscale, credentialsRef: { name: key } }
  sources: { cidrs: [10.0.0.0/24] }
  routes:
    - name: r1
      listen: { port: 8443, protocol: tls-passthrough }
      upstream: { host: 100.64.0.1, port: 443 }
      auth: { inbound: { mode: none } }
`,
			wantSub: "listen.sni must be non-empty",
		},
		{
			name: "mtls without allowedSANs or anyFromCA",
			yaml: `
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata: { name: test }
spec:
  overlay: { driver: tailscale, credentialsRef: { name: key } }
  sources: { cidrs: [10.0.0.0/24] }
  routes:
    - name: r1
      listen:
        port: 8443
        protocol: https
        tls: { certRef: { name: c }, keyRef: { name: k } }
      upstream: { host: 100.64.0.1, port: 443 }
      auth:
        inbound:
          mode: mtls
          mtls: { caRef: { name: ca } }
`,
			wantSub: "allowedSANs",
		},
		{
			name: "token on non-TLS http listener",
			yaml: `
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata: { name: test }
spec:
  overlay: { driver: tailscale, credentialsRef: { name: key } }
  sources: { cidrs: [10.0.0.0/24] }
  routes:
    - name: r1
      listen: { port: 8080, protocol: http }
      upstream: { host: 100.64.0.1, port: 80 }
      auth:
        inbound:
          mode: token
          token: { tokens: [{ name: t1, secretRef: { name: s1 } }] }
`,
			wantSub: "requires a TLS listener",
		},
		{
			name: "injectHeader with inbound none",
			yaml: `
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata: { name: test }
spec:
  overlay: { driver: tailscale, credentialsRef: { name: key } }
  sources: { cidrs: [10.0.0.0/24] }
  routes:
    - name: r1
      listen: { port: 8080, protocol: http }
      upstream: { host: 100.64.0.1, port: 80 }
      auth:
        inbound: { mode: none }
        upstream:
          mode: injectHeader
          injectHeader: { header: Authorization, secretRef: { name: api-tok } }
`,
			wantSub: "allowUnauthenticated",
		},
		{
			name: "duplicate listen ports",
			yaml: `
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata: { name: test }
spec:
  overlay: { driver: tailscale, credentialsRef: { name: key } }
  sources: { cidrs: [10.0.0.0/24] }
  routes:
    - name: r1
      listen: { port: 2222, protocol: tcp }
      upstream: { host: 100.64.0.1, port: 22 }
      auth: { inbound: { mode: none } }
    - name: r2
      listen: { port: 2222, protocol: tcp }
      upstream: { host: 100.64.0.2, port: 22 }
      auth: { inbound: { mode: none } }
`,
			wantSub: "conflicts with",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := v1alpha1.ParseYAML([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %v", tc.wantSub, err)
			}
		})
	}
}

func TestLifecycle_DefaultEphemeralTTL(t *testing.T) {
	l := v1alpha1.LifecycleSpec{Mode: v1alpha1.LifecycleEphemeral}
	if got := l.EffectiveTTL(); got != 24*time.Hour {
		t.Fatalf("expected 24h default TTL, got %v", got)
	}
}
