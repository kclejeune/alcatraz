package v1alpha1

import (
	"strings"
	"testing"
	"time"
)

func oidcClientTestCell() *Cell {
	return &Cell{
		APIVersion: APIVersion,
		Kind:       KindCell,
		Metadata:   ObjectMeta{Name: "oidc-cell"},
		Spec: CellSpec{
			Overlay: OverlaySpec{
				Driver:         "tailscale",
				CredentialsRef: &SecretRef{Name: "ts-key"},
			},
			Sources: &SourcePolicy{CIDRs: []string{"192.168.10.0/24"}},
			OIDCClients: map[string]OIDCClientConfig{
				"corp-sso": {
					Issuer:          "https://idp.example.com",
					ClientID:        "alcatraz-cell",
					ClientSecretRef: SecretRef{Name: "oidc-client-secret"},
					CookieSecretRef: SecretRef{Name: "oidc-cookie-secret"},
					RedirectURL:     "https://apps.example.com/_alcatraz/callback",
					Scopes:          []string{"openid", "profile", "email", "groups"},
					SessionTTL:      Duration{Duration: 4 * time.Hour},
					AllowedDomains:  []string{"example.com"},
				},
			},
			Routes: []RouteSpec{
				{
					Name: "grafana",
					Listen: RouteListenSpec{
						Port:     8080,
						Protocol: ProtocolHTTP,
						Hosts:    []string{"grafana.example.com"},
					},
					Upstream: UpstreamSpec{Host: "100.64.0.10", Port: 3000},
					Auth: RouteAuthSpec{
						Inbound: InboundAuthSpec{
							Mode: InboundAuthOIDC,
							OIDC: &OIDCAuthConfig{
								ClientRef:     "corp-sso",
								RedirectURL:   "https://grafana.example.com/_alcatraz/callback",
								AllowedGroups: []string{"ops"},
							},
						},
					},
				},
				{
					Name: "prometheus",
					Listen: RouteListenSpec{
						Port:     8081,
						Protocol: ProtocolHTTP,
					},
					Upstream: UpstreamSpec{Host: "100.64.0.11", Port: 9090},
					Auth: RouteAuthSpec{
						Inbound: InboundAuthSpec{
							Mode: InboundAuthOIDC,
							OIDC: &OIDCAuthConfig{
								ClientRef: "corp-sso",
							},
						},
					},
				},
			},
		},
	}
}

func TestOIDCClients_ValidationAndReferences(t *testing.T) {
	c := oidcClientTestCell()
	if err := c.Validate(); err != nil {
		t.Fatalf("expected valid cell with reusable oidcClients, got: %v", err)
	}

	// Merging overrides replaces allowlist rather than widening it.
	eff, err := c.Spec.ResolveOIDC(c.Spec.Routes[0].Auth.Inbound.OIDC)
	if err != nil {
		t.Fatalf("ResolveOIDC(grafana): %v", err)
	}
	if eff.Issuer != "https://idp.example.com" || eff.ClientID != "alcatraz-cell" {
		t.Fatalf("expected inherited issuer/clientID, got %+v", eff)
	}
	if eff.RedirectURL != "https://grafana.example.com/_alcatraz/callback" {
		t.Fatalf("expected overridden redirectURL, got %q", eff.RedirectURL)
	}
	if len(eff.AllowedDomains) != 0 || len(eff.AllowedGroups) != 1 ||
		eff.AllowedGroups[0] != "ops" {
		t.Fatalf("expected route allowlist override to replace client allowlist, got %+v", eff)
	}

	// Route without overrides inherits client's default redirectURL and allowlist.
	eff2, err := c.Spec.ResolveOIDC(c.Spec.Routes[1].Auth.Inbound.OIDC)
	if err != nil {
		t.Fatalf("ResolveOIDC(prometheus): %v", err)
	}
	if eff2.RedirectURL != "https://apps.example.com/_alcatraz/callback" {
		t.Fatalf("expected inherited redirectURL, got %q", eff2.RedirectURL)
	}
	if len(eff2.AllowedDomains) != 1 || eff2.AllowedDomains[0] != "example.com" {
		t.Fatalf("expected inherited allowedDomains, got %+v", eff2.AllowedDomains)
	}

	// Cell.References() discovers secrets from spec.oidcClients so warden mounts them.
	refs := c.References()
	found := map[string]bool{}
	for _, r := range refs {
		found[r.Secret.Name] = true
	}
	for _, want := range []string{"ts-key", "oidc-client-secret", "oidc-cookie-secret"} {
		if !found[want] {
			t.Errorf("expected secret %q in Cell.References(), got %+v", want, refs)
		}
	}
}

func TestOIDCClients_ValidationErrors(t *testing.T) {
	t.Run("unknown clientRef", func(t *testing.T) {
		c := oidcClientTestCell()
		c.Spec.Routes[0].Auth.Inbound.OIDC.ClientRef = "missing"
		if err := c.Validate(); err == nil ||
			!strings.Contains(err.Error(), "does not match any entry in spec.oidcClients") {
			t.Fatalf("expected unknown clientRef error, got: %v", err)
		}
	})

	t.Run("cannot mix clientRef with inline identity or secrets", func(t *testing.T) {
		c := oidcClientTestCell()
		c.Spec.Routes[0].Auth.Inbound.OIDC.Issuer = "https://other.example.com"
		c.Spec.Routes[0].Auth.Inbound.OIDC.ClientSecretRef = SecretRef{Name: "other-secret"}
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), "cannot be set together with clientRef") {
			t.Fatalf(
				"expected conflict error when mixing clientRef and inline fields, got: %v",
				err,
			)
		}
	})

	t.Run("missing redirectURL on both client and route", func(t *testing.T) {
		c := oidcClientTestCell()
		cli := c.Spec.OIDCClients["corp-sso"]
		cli.RedirectURL = ""
		c.Spec.OIDCClients["corp-sso"] = cli
		if err := c.Validate(); err == nil ||
			!strings.Contains(err.Error(), "redirectURL is required") {
			t.Fatalf("expected redirectURL required error, got: %v", err)
		}
	})

	t.Run("public Admin UI inherits allowlist from oidcClients", func(t *testing.T) {
		c := oidcClientTestCell()
		c.Spec.UI = &UISpec{
			Mode:    UIModeView,
			Port:    9091,
			Sources: &SourcePolicy{CIDRs: []string{"0.0.0.0/0"}},
			Auth: &InboundAuthSpec{
				Mode: InboundAuthOIDC,
				OIDC: &OIDCAuthConfig{
					ClientRef:   "corp-sso",
					RedirectURL: "https://ui.example.com/_alcatraz/callback",
				},
			},
		}
		if err := c.Validate(); err != nil {
			t.Fatalf(
				"expected public Admin UI inheriting client allowlist to validate, got: %v",
				err,
			)
		}

		// Removing allowlist on client (with none on UI) must fail on public UI.
		cli := c.Spec.OIDCClients["corp-sso"]
		cli.AllowedDomains = nil
		c.Spec.OIDCClients["corp-sso"] = cli
		if err := c.Validate(); err == nil ||
			!strings.Contains(err.Error(), "allowedEmails, allowedDomains, or allowedGroups") {
			t.Fatalf("expected public UI allowlist error, got: %v", err)
		}
	})
}

func TestOIDCRedirectAndCallbackOwnership(t *testing.T) {
	for _, raw := range []string{"http://public.example/cb", "https://user@example.com/cb", "https://example.com/cb#fragment", "https://:8080/cb"} {
		c := oidcClientTestCell()
		c.Spec.Routes[0].Auth.Inbound.OIDC.RedirectURL = raw
		if err := c.Validate(); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	c := oidcClientTestCell()
	a, b := &c.Spec.Routes[0], &c.Spec.Routes[1]
	b.Listen.Port = a.Listen.Port
	b.Listen.Hosts = a.Listen.Hosts
	b.Listen.Paths = []string{"/_alcatraz"}
	b.Auth.Inbound = InboundAuthSpec{Mode: InboundAuthNone}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "callback") {
		t.Fatalf("sibling callback mismatch: %v", err)
	}
	b.Listen.Paths = []string{"/other"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}
