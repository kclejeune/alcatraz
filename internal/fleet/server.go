package fleet

import (
	"context"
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
	"github.com/kclejeune/alcatraz/internal/ui"
)

// Server serves the read-only multi-cell Fleet Dashboard API and embedded SvelteKit SPA.
type Server struct {
	src      Source
	security ListenerSecurity
	logger   *slog.Logger
}

// NewServer constructs a Fleet Dashboard server whose listener enforces security.
func NewServer(src Source, security ListenerSecurity, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{src: src, security: security, logger: logger}
}

// Handler returns the HTTP handler for the Fleet Dashboard (without listener/TLS/auth wrapping).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /", ui.SPAHandler())
	mux.HandleFunc("GET /api/fleet", s.handleFleet)
	mux.HandleFunc("GET /api/status", s.handleStatus)
	return ui.WithSecurityHeaders(mux)
}

// Start binds and serves the Fleet Dashboard on addr with CIDR filtering, auth, concurrency caps,
// rate limiting, and TLS (or explicit trustedEdge enforcement).
func (s *Server) Start(
	ctx context.Context,
	addr string,
	resolver secrets.Resolver,
) (serve func() error, stop func(), err error) {
	sec := s.security
	if err := sec.validate(addr); err != nil {
		return nil, nil, err
	}

	var lc net.ListenConfig
	rawLn, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen fleet %s: %w", addr, err)
	}
	ln := rawLn
	// If running without TLS behind an explicit trustedEdge, enforce the trusted edge CIDRs on
	// the transport peer BEFORE any source/PROXY-v2 policy.
	if sec.TLS == nil && sec.TrustedEdge.active() {
		ln, err = source.WrapListener(ln, &v1alpha1.SourcePolicy{CIDRs: sec.TrustedEdge.CIDRs})
		if err != nil {
			_ = rawLn.Close()
			return nil, nil, fmt.Errorf("wrap fleet trustedEdge listener: %w", err)
		}
	}
	if sec.Sources != nil && len(sec.Sources.CIDRs) > 0 {
		ln, err = source.WrapListener(ln, sec.Sources)
		if err != nil {
			_ = rawLn.Close()
			return nil, nil, fmt.Errorf("wrap fleet listener: %w", err)
		}
	}

	authSpec := sec.Auth
	if authSpec != nil && authSpec.Mode == "" {
		authSpec = nil
	}
	handler, inAuth, err := ui.WrapInboundAuth(s.Handler(), authSpec, resolver)
	if err != nil {
		_ = ln.Close()
		return nil, nil, fmt.Errorf("init fleet auth: %w", err)
	}
	srv := ui.NewHTTPServer(handler)

	watchCtx, cancelWatch := context.WithCancel(ctx)
	if sec.TLS != nil {
		srv.TLSConfig, _, err = ui.NewReloadingTLSConfig(watchCtx, resolver, sec.TLS, s.logger)
		if err != nil {
			cancelWatch()
			_ = ln.Close()
			return nil, nil, fmt.Errorf("fleet TLS: %w", err)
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
	ui.WriteJSON(w, http.StatusOK, map[string]any{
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
	ui.WriteJSON(w, http.StatusOK, snap)
}

// ListenAddr joins address and port for Config.Listen.
func (c *Config) ListenAddr() string {
	return net.JoinHostPort(c.Listen.Address, strconv.Itoa(c.Listen.Port))
}
