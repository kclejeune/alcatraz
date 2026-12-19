package v1alpha1

import (
	"strings"
	"testing"
)

func baseHardeningCell() *Cell {
	return &Cell{
		APIVersion: APIVersion,
		Kind:       KindCell,
		Metadata:   ObjectMeta{Name: "hardened"},
		Spec: CellSpec{
			Overlay: OverlaySpec{
				Driver:         "tailscale",
				CredentialsRef: &SecretRef{Name: "ts-key"},
			},
			Sources: &SourcePolicy{CIDRs: []string{"192.168.10.0/24"}},
			Routes: []RouteSpec{{
				Name:     "web",
				Listen:   RouteListenSpec{Port: 8080, Protocol: ProtocolHTTP},
				Upstream: UpstreamSpec{Host: "100.64.0.10", Port: 80},
				Auth:     RouteAuthSpec{Inbound: InboundAuthSpec{Mode: InboundAuthNone}},
			}},
		},
	}
}

func TestValidate_ResourceOverridesFitLimits(t *testing.T) {
	c := baseHardeningCell()
	c.Spec.Resources = &CellResources{Requests: &ResourceQuantities{Memory: "512Mi"}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "must not exceed") {
		t.Fatalf("expected request above default limit to fail, got %v", err)
	}
	c.Spec.Resources.Limits = &ResourceQuantities{Memory: "1Gi"}
	if err := c.Validate(); err != nil {
		t.Fatalf("expected matching limit override to pass, got %v", err)
	}
	c.Spec.Resources.Requests.Memory = "not-a-quantity"
	if err := c.Validate(); err == nil ||
		!strings.Contains(err.Error(), "valid positive Kubernetes resource quantity") {
		t.Fatalf("expected invalid quantity to fail, got %v", err)
	}
}

func TestValidate_PublicUIHardening(t *testing.T) {
	t.Run(
		"public mutating UI rejects auth.mode none even with allowUnauthenticated",
		func(t *testing.T) {
			c := baseHardeningCell()
			c.Spec.UI = &UISpec{
				Mode:    UIModeToggle,
				Port:    9099,
				Sources: &SourcePolicy{CIDRs: []string{"0.0.0.0/0"}},
				Auth:    &InboundAuthSpec{Mode: InboundAuthNone, AllowUnauthenticated: true},
				ACLs: []UIACLRule{{
					Name:     "ops",
					Subjects: UIACLSubject{Users: []string{"alice"}},
					Routes:   []string{"*"},
					Actions:  []UIAction{UIActionToggle},
				}},
			}
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), "not permitted for mutating mode") {
				t.Fatalf("expected anonymous public mutating UI rejection, got %v", err)
			}
		},
	)

	t.Run("public mutating UI requires explicit ACLs and allowedUpstreams", func(t *testing.T) {
		c := baseHardeningCell()
		c.Spec.UI = &UISpec{
			Mode:    UIModeRoutes,
			Port:    9099,
			Sources: &SourcePolicy{CIDRs: []string{"203.0.113.0/24"}},
			TLS: &ListenerTLSConfig{
				CertRef: SecretRef{Name: "ui-cert"},
				KeyRef:  SecretRef{Name: "ui-key"},
			},
			Auth: &InboundAuthSpec{
				Mode: InboundAuthBasic,
				Basic: &BasicAuthConfig{
					Users: []BasicAuthUser{{Username: "alice", PasswordRef: SecretRef{Name: "pw"}}},
				},
			},
		}
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), "acls must be non-empty") ||
			!strings.Contains(err.Error(), "allowedUpstreams must be non-empty") {
			t.Fatalf("expected ACL and allowedUpstreams errors, got %v", err)
		}

		// Adding both ACLs and allowedUpstreams makes it valid.
		c.Spec.UI.ACLs = []UIACLRule{{
			Name:     "ops",
			Subjects: UIACLSubject{Users: []string{"alice"}},
			Routes:   []string{"*"},
			Actions:  []UIAction{UIActionEdit},
		}}
		c.Spec.UI.AllowedUpstreams = []string{"100.64.0.0/10"}
		if err := c.Validate(); err != nil {
			t.Fatalf("expected valid public UI with ACLs and allowedUpstreams, got %v", err)
		}
	})

	t.Run("public OIDC Admin UI requires claim allowlist", func(t *testing.T) {
		c := baseHardeningCell()
		c.Spec.UI = &UISpec{
			Mode:    UIModeView,
			Port:    9099,
			Sources: &SourcePolicy{CIDRs: []string{"0.0.0.0/0"}},
			TLS: &ListenerTLSConfig{
				CertRef: SecretRef{Name: "ui-cert"},
				KeyRef:  SecretRef{Name: "ui-key"},
			},
			Auth: &InboundAuthSpec{
				Mode: InboundAuthOIDC,
				OIDC: &OIDCAuthConfig{
					Issuer:          "https://idp.example.com",
					ClientID:        "ui",
					ClientSecretRef: SecretRef{Name: "oidc-secret"},
					CookieSecretRef: SecretRef{Name: "oidc-cookie"},
					RedirectURL:     "https://ui.example.com/_alcatraz/oidc/callback",
				},
			},
		}
		err := c.Validate()
		if err == nil ||
			!strings.Contains(err.Error(), "allowedEmails, allowedDomains, or allowedGroups") {
			t.Fatalf("expected OIDC allowlist error for public Admin UI, got %v", err)
		}

		c.Spec.UI.Auth.OIDC.AllowedGroups = []string{"alcatraz-admins"}
		if err := c.Validate(); err != nil {
			t.Fatalf("expected valid public OIDC UI with allowedGroups, got %v", err)
		}
	})

	t.Run("UI LoadBalancer exposure counts as public even with private CIDRs", func(t *testing.T) {
		c := baseHardeningCell()
		c.Spec.UI = &UISpec{
			Mode:     UIModeToggle,
			Port:     9099,
			Sources:  &SourcePolicy{CIDRs: []string{"192.168.10.0/24"}},
			Exposure: &ExposureSpec{ServiceType: "LoadBalancer"},
			Auth:     &InboundAuthSpec{Mode: InboundAuthNone, AllowUnauthenticated: true},
		}
		if err := c.Validate(); err == nil {
			t.Fatal("expected LoadBalancer UI exposure to enforce public UI rules")
		}
	})
}

func TestValidate_PasswordPublicOrigin(t *testing.T) {
	c := baseHardeningCell()
	c.Spec.Sources = &SourcePolicy{CIDRs: []string{"0.0.0.0/0"}}
	c.Spec.Routes[0].Auth.Inbound = InboundAuthSpec{
		Mode: InboundAuthPassword,
		Password: &PasswordAuthConfig{
			SecretRef:       SecretRef{Name: "pin"},
			CookieSecretRef: SecretRef{Name: "cookie"},
		},
	}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "publicOrigin") {
		t.Fatalf(
			"expected plain HTTP public password route without publicOrigin to fail, got %v",
			err,
		)
	}

	c.Spec.Routes[0].Auth.Inbound.Password.PublicOrigin = "http://app.example.com"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("expected non-https publicOrigin to fail, got %v", err)
	}

	c.Spec.Routes[0].Auth.Inbound.Password.PublicOrigin = "https://app.example.com"
	if err := c.Validate(); err != nil {
		t.Fatalf("expected https publicOrigin to pass, got %v", err)
	}
}

func TestValidate_TelemetryOffHostInsecureRejected(t *testing.T) {
	c := baseHardeningCell()
	c.Spec.Telemetry = &TelemetrySpec{
		OTLP: &OTLPSpec{
			Endpoint: "collector.example.com:4317",
			Insecure: true,
		},
	}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("expected off-host insecure OTLP to be rejected, got %v", err)
	}

	c.Spec.Telemetry.OTLP.Endpoint = "127.0.0.1:4317"
	if err := c.Validate(); err != nil {
		t.Fatalf("expected loopback insecure OTLP to pass, got %v", err)
	}
}

func TestValidate_ResourcesAndL7BodyTimeouts(t *testing.T) {
	c := baseHardeningCell()
	c.Spec.Resources = &CellResources{
		Requests:       &ResourceQuantities{CPU: "100m", Memory: "128Mi"},
		Limits:         &ResourceQuantities{CPU: "1", Memory: "512Mi", EphemeralStorage: "512Mi"},
		StateSizeLimit: "256Mi",
	}
	c.Spec.Routes[0].Limits = &RouteLimits{
		MaxRequestBodyBytes: 1 << 20,
		ReadTimeout:         Duration{Duration: 15_000_000_000},
		RequestTimeout:      Duration{Duration: 30_000_000_000},
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("expected valid resources and L7 limits, got %v", err)
	}

	c.Spec.Resources.Limits.Memory = "-64Mi"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "limits.memory") {
		t.Fatalf("expected negative resource quantity error, got %v", err)
	}
}
