package v1alpha1

import (
	"strings"
	"testing"
)

func TestValidate_PostMVPFeatures(t *testing.T) {
	t.Run("overlay-listener with overlayIdentity", func(t *testing.T) {
		c := &Cell{
			APIVersion: APIVersion,
			Kind:       KindCell,
			Metadata:   ObjectMeta{Name: "trusted-listener"},
			Spec: CellSpec{
				Role: CellRoleOverlayListener,
				Overlay: OverlaySpec{
					Driver:         "tailscale",
					CredentialsRef: &SecretRef{Name: "ts-key"},
				},
				Sources: &SourcePolicy{CIDRs: []string{"100.64.0.0/10"}},
				Routes: []RouteSpec{{
					Name:     "db",
					Listen:   RouteListenSpec{Port: 5432, Protocol: ProtocolTCP},
					Upstream: UpstreamSpec{Host: "100.64.0.20", Port: 5432},
					Auth: RouteAuthSpec{
						Inbound: InboundAuthSpec{
							Mode: InboundAuthOverlayIdentity,
							OverlayIdentity: &OverlayIdentityAuthConfig{
								AllowedTags: []string{"tag:ops"},
							},
						},
					},
				}},
			},
		}
		if err := c.Validate(); err != nil {
			t.Fatalf("expected valid overlay-listener cell, got %v", err)
		}
	})

	t.Run("overlayIdentity rejected on dialer role", func(t *testing.T) {
		c := &Cell{
			APIVersion: APIVersion,
			Kind:       KindCell,
			Metadata:   ObjectMeta{Name: "bad-dialer"},
			Spec: CellSpec{
				Overlay: OverlaySpec{
					Driver:         "tailscale",
					CredentialsRef: &SecretRef{Name: "ts-key"},
				},
				Sources: &SourcePolicy{CIDRs: []string{"192.168.10.0/24"}},
				Routes: []RouteSpec{{
					Name:     "db",
					Listen:   RouteListenSpec{Port: 5432, Protocol: ProtocolTCP},
					Upstream: UpstreamSpec{Host: "100.64.0.20", Port: 5432},
					Auth: RouteAuthSpec{
						Inbound: InboundAuthSpec{
							Mode: InboundAuthOverlayIdentity,
							OverlayIdentity: &OverlayIdentityAuthConfig{
								AllowedTags: []string{"tag:ops"},
							},
						},
					},
				}},
			},
		}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "overlay-listener") {
			t.Fatalf("expected overlay-listener role error, got %v", err)
		}
	})

	t.Run("shared-port HTTPS with ACME and OIDC", func(t *testing.T) {
		c := &Cell{
			APIVersion: APIVersion,
			Kind:       KindCell,
			Metadata:   ObjectMeta{Name: "public-gw"},
			Spec: CellSpec{
				Overlay: OverlaySpec{
					Driver:         "tailscale",
					CredentialsRef: &SecretRef{Name: "ts-key"},
				},
				Sources: &SourcePolicy{CIDRs: []string{"0.0.0.0/0"}},
				UI: &UISpec{
					Mode:    UIModeToggle,
					Port:    9099,
					Sources: &SourcePolicy{CIDRs: []string{"192.168.10.0/24"}},
					Auth: &InboundAuthSpec{
						Mode:                 InboundAuthNone,
						AllowUnauthenticated: true,
					},
				},
				Routes: []RouteSpec{
					{
						Name: "app-a",
						Listen: RouteListenSpec{
							Port:     443,
							Protocol: ProtocolHTTPS,
							Hosts:    []string{"a.example.com"},
							TLS: &ListenerTLSConfig{
								ACME: &ACMEConfig{Enabled: true, Hosts: []string{"a.example.com"}},
							},
						},
						Upstream: UpstreamSpec{Host: "a.tail.ts.net", Port: 80},
						Auth: RouteAuthSpec{
							Inbound: InboundAuthSpec{
								Mode: InboundAuthOIDC,
								OIDC: &OIDCAuthConfig{
									Issuer:          "https://auth.example.com",
									ClientID:        "alcatraz",
									ClientSecretRef: SecretRef{Name: "oidc-secret"},
									CookieSecretRef: SecretRef{Name: "oidc-cookie"},
									RedirectURL:     "https://a.example.com/_alcatraz/oidc/callback",
								},
							},
						},
					},
					{
						Name: "app-b",
						Listen: RouteListenSpec{
							Port:     443,
							Protocol: ProtocolHTTPS,
							Hosts:    []string{"b.example.com"},
							TLS: &ListenerTLSConfig{
								ACME: &ACMEConfig{Enabled: true, Hosts: []string{"b.example.com"}},
							},
						},
						Upstream: UpstreamSpec{Host: "b.tail.ts.net", Port: 80},
						Auth:     RouteAuthSpec{Inbound: InboundAuthSpec{Mode: InboundAuthNone}},
					},
				},
			},
		}
		if err := c.Validate(); err != nil {
			t.Fatalf("expected valid shared-port ACME+OIDC+UI cell, got %v", err)
		}
	})
}
