package ui

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/auth"
	"github.com/kclejeune/alcatraz/internal/secrets"
	"github.com/kclejeune/alcatraz/internal/tlsutil"
)

// WrapInboundAuth wraps h with the inbound authenticator described by spec, attaching the
// authenticated auth.Principal to the request context. It is shared by the single-cell Admin UI
// and the multi-cell Fleet Dashboard so both listeners enforce identical authentication.
//
// A nil spec or mode "none" returns h unchanged. The returned InboundAuthenticator is non-nil only
// for authenticators that may contribute an mTLS verifier to the listener's TLS config.
func WrapInboundAuth(
	h http.Handler,
	spec *v1alpha1.InboundAuthSpec,
	resolver secrets.Resolver,
) (http.Handler, auth.InboundAuthenticator, error) {
	if spec == nil || spec.Mode == v1alpha1.InboundAuthNone {
		return h, nil, nil
	}
	switch spec.Mode {
	case v1alpha1.InboundAuthOIDC:
		oidcAuth, err := auth.NewOIDCAuthenticator(spec.OIDC, resolver, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("oidc auth: %w", err)
		}
		return oidcAuth.Middleware(h), nil, nil
	case v1alpha1.InboundAuthPassword:
		pwdAuth, err := auth.NewPasswordAuthenticator(spec.Password, resolver)
		if err != nil {
			return nil, nil, fmt.Errorf("password auth: %w", err)
		}
		return pwdAuth.Middleware(h), nil, nil
	}
	inAuth, err := auth.NewInbound(*spec, resolver)
	if err != nil {
		return nil, nil, err
	}
	pa, hasPrincipal := inAuth.(auth.PrincipalAuthenticator)
	br, hasRealm := inAuth.(auth.BasicRealmProvider)
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var principal auth.Principal
		var authErr error
		if hasPrincipal {
			principal, _, authErr = pa.AuthenticatePrincipal(r)
		} else {
			principal.User, _, authErr = inAuth.Authenticate(r)
		}
		if authErr != nil {
			if hasRealm {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm=%q`, br.BasicRealm()))
			}
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), principal)))
	})
	return wrapped, inAuth, nil
}

// NewReloadingTLSConfig builds a TLS server config backed by a hot-reloading certificate whose
// watcher runs until ctx is cancelled.
func NewReloadingTLSConfig(
	ctx context.Context,
	resolver secrets.Resolver,
	cfg *v1alpha1.ListenerTLSConfig,
	logger *slog.Logger,
) (*tls.Config, *tlsutil.CertReloader, error) {
	certLoader, err := tlsutil.NewCertReloader(resolver, cfg.CertRef, cfg.KeyRef, logger)
	if err != nil {
		return nil, nil, err
	}
	go certLoader.Watch(ctx)
	return &tls.Config{
		MinVersion:     tlsutil.ParseMinVersion(cfg.MinVersion),
		GetCertificate: certLoader.GetCertificate,
	}, certLoader, nil
}

// WithSecurityHeaders sets anti-sniffing and anti-framing headers on every response.
func WithSecurityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w.Header())
		h.ServeHTTP(w, r)
	})
}

func setSecurityHeaders(h http.Header) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
}

// WriteJSON writes v as a JSON response with the given status code.
func WriteJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
