package fleet

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/auth"
	"github.com/kclejeune/alcatraz/internal/secrets"
	"github.com/kclejeune/alcatraz/internal/source"
	"github.com/kclejeune/alcatraz/internal/tlsutil"
	"github.com/kclejeune/alcatraz/internal/ui"
)

// Server serves the read-only multi-cell Fleet Dashboard API and embedded SvelteKit SPA.
type Server struct {
	src     Source
	sources *v1alpha1.SourcePolicy
	authCfg *v1alpha1.InboundAuthSpec
	tlsCfg  *v1alpha1.ListenerTLSConfig
	logger  *slog.Logger
}

// NewServer constructs a Fleet Dashboard server.
func NewServer(
	src Source,
	sources *v1alpha1.SourcePolicy,
	authCfg *v1alpha1.InboundAuthSpec,
	tlsCfg *v1alpha1.ListenerTLSConfig,
	logger *slog.Logger,
) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		src:     src,
		sources: sources,
		authCfg: authCfg,
		tlsCfg:  tlsCfg,
		logger:  logger,
	}
}

// Handler returns the HTTP handler for the Fleet Dashboard (without listener/TLS/auth wrapping).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /", ui.SPAHandler())
	mux.HandleFunc("GET /api/fleet", s.handleFleet)
	mux.HandleFunc("GET /api/status", s.handleStatus)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		mux.ServeHTTP(w, r)
	})
}

// Start binds and serves the Fleet Dashboard on addr with optional CIDR filtering, auth, and TLS.
func (s *Server) Start(
	ctx context.Context,
	addr string,
	resolver secrets.Resolver,
) (serve func() error, stop func(), err error) {
	var lc net.ListenConfig
	rawLn, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen fleet %s: %w", addr, err)
	}
	ln := rawLn
	if s.sources != nil && len(s.sources.CIDRs) > 0 {
		ln, err = source.WrapListener(rawLn, s.sources)
		if err != nil {
			_ = rawLn.Close()
			return nil, nil, fmt.Errorf("wrap fleet listener: %w", err)
		}
	}

	var inAuth auth.InboundAuthenticator
	handler := s.Handler()
	if s.authCfg != nil && s.authCfg.Mode != "" && s.authCfg.Mode != v1alpha1.InboundAuthNone {
		switch s.authCfg.Mode {
		case v1alpha1.InboundAuthOIDC:
			oidcAuth, err := auth.NewOIDCAuthenticator(s.authCfg.OIDC, resolver, nil)
			if err != nil {
				_ = ln.Close()
				return nil, nil, fmt.Errorf("init fleet oidc auth: %w", err)
			}
			handler = oidcAuth.Middleware(handler)
		case v1alpha1.InboundAuthPassword:
			pwdAuth, err := auth.NewPasswordAuthenticator(s.authCfg.Password, resolver)
			if err != nil {
				_ = ln.Close()
				return nil, nil, fmt.Errorf("init fleet password auth: %w", err)
			}
			handler = pwdAuth.Middleware(handler)
		default:
			inAuth, err = auth.NewInbound(*s.authCfg, resolver)
			if err != nil {
				_ = ln.Close()
				return nil, nil, fmt.Errorf("init fleet auth: %w", err)
			}
			base := handler
			handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var principal auth.Principal
				var authErr error
				if pa, ok := inAuth.(auth.PrincipalAuthenticator); ok {
					principal, _, authErr = pa.AuthenticatePrincipal(r)
				} else {
					var ident string
					ident, _, authErr = inAuth.Authenticate(r)
					principal = auth.Principal{User: ident}
				}
				if authErr != nil {
					if br, ok := inAuth.(auth.BasicRealmProvider); ok {
						w.Header().
							Set("WWW-Authenticate", fmt.Sprintf(`Basic realm=%q`, br.BasicRealm()))
					}
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				base.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), principal)))
			})
		}
	}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
	}

	watchCtx, cancelWatch := context.WithCancel(ctx)
	if s.tlsCfg != nil {
		certLoader, err := tlsutil.NewCertReloader(
			resolver,
			s.tlsCfg.CertRef,
			s.tlsCfg.KeyRef,
			s.logger,
		)
		if err != nil {
			cancelWatch()
			_ = ln.Close()
			return nil, nil, fmt.Errorf("fleet TLS: %w", err)
		}
		go certLoader.Watch(watchCtx)
		srv.TLSConfig = &tls.Config{
			MinVersion:     tlsutil.ParseMinVersion(s.tlsCfg.MinVersion),
			GetCertificate: certLoader.GetCertificate,
		}
		if inAuth != nil && inAuth.MTLSVerifier() != nil {
			inAuth.MTLSVerifier().ApplyToTLSConfig(srv.TLSConfig)
		}
	}

	s.logger.Info("fleet dashboard listening", "addr", ln.Addr().String())
	serve = func() error {
		if srv.TLSConfig != nil {
			return srv.ServeTLS(ln, "", "")
		}
		return srv.Serve(ln)
	}
	stop = func() {
		cancelWatch()
		sCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(sCtx)
	}
	return serve, stop, nil
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":   "fleet",
		"cell":   "fleet",
		"up":     true,
		"user":   p.User,
		"groups": p.Groups,
	})
}

func (s *Server) handleFleet(w http.ResponseWriter, r *http.Request) {
	snap, err := s.src.Snapshot(r.Context())
	if err != nil {
		s.logger.Warn("fleet snapshot error", "error", err)
		http.Error(w, "fleet snapshot unavailable", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// ListenAddr joins address and port for Config.Listen.
func (c *Config) ListenAddr() string {
	return net.JoinHostPort(c.Listen.Address, strconv.Itoa(c.Listen.Port))
}
