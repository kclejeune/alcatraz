package ui

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/auth"
	"github.com/kclejeune/alcatraz/internal/httpserver"
	"github.com/kclejeune/alcatraz/internal/secrets"
	"github.com/kclejeune/alcatraz/internal/source"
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
	return WrapInboundAuthWithOIDCClients(h, spec, nil, resolver)
}

// WrapInboundAuthWithOIDCClients wraps h with the inbound authenticator described by spec,
// resolving oidc.clientRef against oidcClients when configured.
func WrapInboundAuthWithOIDCClients(
	h http.Handler,
	spec *v1alpha1.InboundAuthSpec,
	oidcClients map[string]*auth.OIDCClient,
	resolver secrets.Resolver,
) (http.Handler, auth.InboundAuthenticator, error) {
	if spec == nil || spec.Mode == v1alpha1.InboundAuthNone {
		return h, nil, nil
	}
	switch spec.Mode {
	case v1alpha1.InboundAuthOIDC:
		oidcAuth, err := auth.NewOIDCAuthenticatorWithClients(spec.OIDC, oidcClients, resolver, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("oidc auth: %w", err)
		}
		oidcAuth.IsolateAdmin()
		return oidcAuth.Middleware(h), nil, nil
	case v1alpha1.InboundAuthPassword:
		pwdAuth, err := auth.NewPasswordAuthenticator(spec.Password, resolver)
		if err != nil {
			return nil, nil, fmt.Errorf("password auth: %w", err)
		}
		pwdAuth.ScopeCookie("admin")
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

// WithSecurityHeaders sets anti-sniffing, anti-framing, referrer, cache-control (no-store on API
// endpoints), and HSTS (over TLS) headers on every response.
func WithSecurityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w.Header(), r)
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
		}
		h.ServeHTTP(w, r)
	})
}

func setSecurityHeaders(h http.Header, r *http.Request) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	if r.TLS != nil {
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
}

// WriteJSON writes v as a non-cacheable JSON response with the given status code.
func WriteJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// NewHTTPServer returns the server shared by the Admin UI and Fleet Dashboard listeners: h behind
// concurrency and per-source rate limits, with bounded timeouts and headers, and the PROXY v2
// transport peer attached to each request for trustedHeader checks.
func NewHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           WithLimits(h, 64, 60, 120),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ConnContext:       source.ConnContext,
	}
}

const (
	maxUIRateBuckets = 1024
	uiRateIdleTTL    = 5 * time.Minute
)

type uiRateEntry struct {
	lim      *rate.Limiter
	lastSeen time.Time
}

// uiRateLimiter is a bounded per-source-IP token bucket. Unlike the proxy's per-route limiter,
// which evicts its oldest entry at capacity, it fails closed for new sources.
type uiRateLimiter struct {
	rps   rate.Limit
	burst int

	mu      sync.Mutex
	buckets map[string]*uiRateEntry
}

func (l *uiRateLimiter) allow(remoteAddr string) bool {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.buckets[host]
	if !ok {
		if len(l.buckets) >= maxUIRateBuckets {
			maps.DeleteFunc(l.buckets, func(_ string, e *uiRateEntry) bool {
				return now.Sub(e.lastSeen) > uiRateIdleTTL
			})
		}
		if len(l.buckets) >= maxUIRateBuckets {
			return false
		}
		e = &uiRateEntry{lim: rate.NewLimiter(l.rps, l.burst)}
		l.buckets[host] = e
	}
	e.lastSeen = now
	return e.lim.Allow()
}

// WithLimits wraps h with a concurrency cap (returning 503 when saturated) and a bounded
// per-source-IP token bucket rate limiter (returning 429 when exceeded).
func WithLimits(h http.Handler, maxActive int, rps float64, burst int) http.Handler {
	limited := httpserver.LimitConcurrency(h, maxActive)
	limiter := &uiRateLimiter{
		rps:     rate.Limit(rps),
		burst:   burst,
		buckets: make(map[string]*uiRateEntry),
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !limiter.allow(r.RemoteAddr) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		limited.ServeHTTP(w, r)
	})
}
