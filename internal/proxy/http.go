package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/audit"
	"github.com/kclejeune/alcatraz/internal/auth"
	"github.com/kclejeune/alcatraz/internal/driver"
	"github.com/kclejeune/alcatraz/internal/metrics"
	"github.com/kclejeune/alcatraz/internal/secrets"
	"github.com/kclejeune/alcatraz/internal/source"
	"github.com/kclejeune/alcatraz/internal/telemetry"
	"github.com/kclejeune/alcatraz/internal/tlsutil"
)

const (
	defaultResponseHeaderTimeout = 30 * time.Second
	defaultMaxHeaderBytes        = 64 << 10 // 64 KiB
)

type (
	inboundStripCtxKey struct{}
	handshakeTimerKey  struct{}
)

// L7Route serves http, https, and grpc (h2c or TLS) routes with inbound/upstream auth,
// per-route limits, audit logging, and Prometheus metrics.
type L7Route struct {
	cellName           string
	route              v1alpha1.RouteSpec
	bindAddr           string
	upstream           string // host:port
	sources            *v1alpha1.SourcePolicy
	dialer             *driver.Dialer
	limits             routeLimits
	inboundAuth        auth.InboundAuthenticator
	oidcAuth           *auth.OIDCAuthenticator
	passwordAuth       *auth.PasswordAuthenticator
	upstreamPolicy     *auth.UpstreamPolicy
	certReloader       *tlsutil.CertReloader
	acmeTLS            *tls.Config
	acmeStop           func()
	allowedHosts       map[string]struct{}
	allowedPaths       []string
	rateLimiter        *ipRateLimiter
	crowdsec           *source.CrowdSecBouncer
	crowdsecFailClosed bool
	upstreamCA         *tls.Config
	auditor            *audit.Logger
	metrics            *metrics.Collector
	telemetry          *telemetry.Provider
	logger             *slog.Logger

	mu       sync.Mutex
	listener net.Listener
	udpConn  net.PacketConn
	tlsCfg   *tls.Config
	server   *http.Server
	h3Server *http3.Server
}

// NewL7Route builds an L7Route for http, https, or grpc protocols.
func NewL7Route(
	cellName string,
	route v1alpha1.RouteSpec,
	bindAddr string,
	stateDir string,
	sources *v1alpha1.SourcePolicy,
	dialer *driver.Dialer,
	resolver secrets.Resolver,
	auditor *audit.Logger,
	m *metrics.Collector,
	tp *telemetry.Provider,
	logger *slog.Logger,
) (*L7Route, error) {
	return NewL7RouteWithOIDCClients(
		cellName, route, bindAddr, stateDir, sources, dialer, resolver, nil, auditor, m, tp, logger,
	)
}

// NewL7RouteWithOIDCClients builds an L7Route using optional cell-level reusable OIDC clients for
// routes that specify auth.inbound.oidc.clientRef.
func NewL7RouteWithOIDCClients(
	cellName string,
	route v1alpha1.RouteSpec,
	bindAddr string,
	stateDir string,
	sources *v1alpha1.SourcePolicy,
	dialer *driver.Dialer,
	resolver secrets.Resolver,
	oidcClients map[string]*auth.OIDCClient,
	auditor *audit.Logger,
	m *metrics.Collector,
	tp *telemetry.Provider,
	logger *slog.Logger,
) (*L7Route, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if tp == nil {
		tp = telemetry.NewNoop()
	}
	logger = logger.With("route", route.Name, "protocol", string(route.Listen.Protocol))

	var inAuth auth.InboundAuthenticator
	var oidcAuth *auth.OIDCAuthenticator
	var passwordAuth *auth.PasswordAuthenticator
	switch route.Auth.Inbound.Mode {
	case v1alpha1.InboundAuthOIDC:
		var err error
		oidcAuth, err = auth.NewOIDCAuthenticatorWithClients(
			route.Auth.Inbound.OIDC,
			oidcClients,
			resolver,
			nil,
		)
		if err != nil {
			return nil, fmt.Errorf("route %q oidc auth: %w", route.Name, err)
		}
		oidcAuth.ScopeInlineCookie(cellName + "|" + route.Name)
		inAuth, _ = auth.NewInbound(
			v1alpha1.InboundAuthSpec{Mode: v1alpha1.InboundAuthNone},
			resolver,
		)
	case v1alpha1.InboundAuthPassword:
		var err error
		passwordAuth, err = auth.NewPasswordAuthenticator(route.Auth.Inbound.Password, resolver)
		if err != nil {
			return nil, fmt.Errorf("route %q password auth: %w", route.Name, err)
		}
		passwordAuth.ScopeCookie(cellName + "|" + route.Name)
		inAuth, _ = auth.NewInbound(
			v1alpha1.InboundAuthSpec{Mode: v1alpha1.InboundAuthNone},
			resolver,
		)
	default:
		var err error
		inAuth, err = auth.NewInbound(route.Auth.Inbound, resolver)
		if err != nil {
			return nil, fmt.Errorf("route %q inbound auth: %w", route.Name, err)
		}
	}
	upPolicy, err := auth.NewUpstreamPolicy(route.Auth.Upstream, resolver, logger)
	if err != nil {
		return nil, fmt.Errorf("route %q upstream auth: %w", route.Name, err)
	}

	var certReloader *tlsutil.CertReloader
	var acmeTLS *tls.Config
	var acmeStop func()
	if route.Listen.HasTLS() {
		if route.Listen.TLS.ACME != nil && route.Listen.TLS.ACME.Enabled {
			acmeTLS, acmeStop, err = NewACMETLSConfig(route.Listen.TLS.ACME, stateDir)
			if err != nil {
				return nil, fmt.Errorf("route %q acme TLS: %w", route.Name, err)
			}
		} else {
			certReloader, err = tlsutil.NewCertReloader(
				resolver,
				route.Listen.TLS.CertRef,
				route.Listen.TLS.KeyRef,
				logger,
			)
			if err != nil {
				return nil, fmt.Errorf("route %q listener TLS: %w", route.Name, err)
			}
		}
	}

	var allowedHosts map[string]struct{}
	if len(route.Listen.Hosts) > 0 {
		allowedHosts = make(map[string]struct{}, len(route.Listen.Hosts))
		for _, h := range route.Listen.Hosts {
			if nh := NormalizeHost(h); nh != "" {
				allowedHosts[nh] = struct{}{}
			}
		}
	}

	var upTLS *tls.Config
	useUpstreamTLS := route.Upstream.TLS != nil && route.Upstream.TLS.Mode == "reoriginate"
	if upPolicy.MTLSReloader() != nil && !useUpstreamTLS {
		return nil, fmt.Errorf(
			"route %q: upstream mTLS requires upstream.tls.mode \"reoriginate\"",
			route.Name,
		)
	}
	if useUpstreamTLS {
		caPool, err := tlsutil.LoadCAPool(resolver, route.Upstream.TLS.CARef)
		if err != nil {
			return nil, fmt.Errorf("route %q upstream TLS: %w", route.Name, err)
		}
		serverName := route.Upstream.TLS.ServerName
		if serverName == "" {
			serverName = route.Upstream.Host
		}
		upTLS = &tls.Config{
			MinVersion: tlsutil.ParseMinVersion(route.Upstream.TLS.MinVersion),
			RootCAs:    caPool,
			ServerName: serverName,
		}
		if route.Listen.Protocol == v1alpha1.ProtocolGRPC {
			upTLS.NextProtos = []string{"h2"}
		}
		if rel := upPolicy.MTLSReloader(); rel != nil {
			upTLS.GetClientCertificate = rel.GetClientCertificate
		}
	}

	var rateLim *ipRateLimiter
	if route.Limits != nil && route.Limits.RateLimit != nil {
		rateLim = newIPRateLimiter(route.Limits.RateLimit)
	}

	return &L7Route{
		cellName:       cellName,
		route:          route,
		bindAddr:       bindAddr,
		upstream:       upstreamAddr(route),
		sources:        sources,
		dialer:         dialer,
		limits:         resolveLimits(route.Limits, defaultIdleTimeout),
		inboundAuth:    inAuth,
		oidcAuth:       oidcAuth,
		passwordAuth:   passwordAuth,
		upstreamPolicy: upPolicy,
		certReloader:   certReloader,
		acmeTLS:        acmeTLS,
		acmeStop:       acmeStop,
		allowedHosts:   allowedHosts,
		allowedPaths:   append([]string(nil), route.Listen.Paths...),
		rateLimiter:    rateLim,
		upstreamCA:     upTLS,
		auditor:        auditor,
		metrics:        m,
		telemetry:      tp,
		logger:         logger,
	}, nil
}

// SetCrowdSecBouncer attaches a shared CrowdSec LAPI bouncer to this route with the route's
// effective failClosed policy. The caller owns the bouncer lifecycle so sibling routes share one
// LAPI stream cursor.
func (r *L7Route) SetCrowdSecBouncer(b *source.CrowdSecBouncer, failClosed bool) {
	r.mu.Lock()
	r.crowdsec = b
	r.crowdsecFailClosed = failClosed
	r.mu.Unlock()
}

func (r *L7Route) getCrowdSec() (*source.CrowdSecBouncer, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.crowdsec, r.crowdsecFailClosed
}

func (r *L7Route) Listen(ctx context.Context) (net.Addr, error) {
	rawLn, err := ListenRoute(ctx, r.bindAddr, r.route)
	if err != nil {
		return nil, err
	}
	return r.ListenWith(ctx, rawLn)
}

// BuildTLSConfig returns the listener TLS configuration for this route (or nil for plain HTTP/h2c).
func (r *L7Route) BuildTLSConfig() *tls.Config {
	if !r.route.Listen.HasTLS() {
		return nil
	}
	var tc *tls.Config
	var minVer uint16 = tls.VersionTLS12
	if r.route.Listen.TLS != nil {
		minVer = tlsutil.ParseMinVersion(r.route.Listen.TLS.MinVersion)
	}
	if r.acmeTLS != nil {
		tc = r.acmeTLS.Clone()
		tc.MinVersion = minVer
	} else {
		tc = &tls.Config{
			MinVersion:     minVer,
			GetCertificate: r.certReloader.GetCertificate,
			NextProtos:     []string{"h2", "http/1.1"},
		}
	}
	if mv := r.inboundAuth.MTLSVerifier(); mv != nil {
		mv.ApplyToTLSConfig(tc)
	}
	return tc
}

// ListenWith wraps an externally bound listener (such as an overlay listener) for L7 serving.
func (r *L7Route) ListenWith(ctx context.Context, rawLn net.Listener) (net.Addr, error) {
	wrapped, err := source.WrapListener(rawLn, r.sources)
	if err != nil {
		_ = rawLn.Close()
		return nil, err
	}

	var ln net.Listener = wrapped
	tc := r.BuildTLSConfig()
	if tc != nil {
		ln = tls.NewListener(wrapped, tc)
	}

	var udpPC net.PacketConn
	if r.route.Listen.Protocol == v1alpha1.ProtocolHTTPS && r.route.Listen.HTTP3 {
		allow, err := source.ParseAllowlist(r.sources.CIDRs)
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		var lc net.ListenConfig
		// Bind UDP on the exact same address/port as the TCP HTTPS listener.
		rawPC, err := lc.ListenPacket(ctx, "udp", rawLn.Addr().String())
		if err != nil {
			_ = ln.Close()
			return nil, fmt.Errorf(
				"listen udp (http3) %s for route %q: %w",
				rawLn.Addr().String(),
				r.route.Name,
				err,
			)
		}
		udpPC = &allowlistPacketConn{PacketConn: rawPC, allowlist: allow}
		r.logger.Info("http3/quic listening", "addr", rawPC.LocalAddr().String())
	}

	r.mu.Lock()
	r.listener = ln
	r.udpConn = udpPC
	r.tlsCfg = tc
	r.mu.Unlock()
	r.logger.Info("listening", "addr", rawLn.Addr().String())
	return rawLn.Addr(), nil
}

// BuildHandler constructs the full HTTP/gRPC handler (including OIDC, inbound auth, host check,
// scrubbing, tracing, and audit logging) for standalone or HostMux-shared serving.
func (r *L7Route) BuildHandler(ctx context.Context, altSvcPort int) (http.Handler, func()) {
	if r.certReloader != nil {
		go r.certReloader.Watch(ctx)
	}
	if rel := r.upstreamPolicy.MTLSReloader(); rel != nil {
		go rel.Watch(ctx)
	}

	scheme := "http"
	if r.upstreamCA != nil {
		scheme = "https"
	}
	targetURL := &url.URL{Scheme: scheme, Host: r.upstream}

	tr := &http.Transport{
		DialContext: func(dCtx context.Context, _, _ string) (net.Conn, error) {
			tCtx, cancel := context.WithTimeout(dCtx, r.limits.dial)
			defer cancel()
			return r.dialer.DialTarget(tCtx, "tcp", r.route.Upstream.Host, r.route.Upstream.Port)
		},
		TLSClientConfig:        r.upstreamCA,
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  r.limits.respHeader,
		IdleConnTimeout:        r.limits.idle,
		MaxResponseHeaderBytes: int64(r.limits.maxHeaderBytes),
		ForceAttemptHTTP2: r.route.Listen.Protocol == v1alpha1.ProtocolGRPC ||
			r.upstreamCA != nil,
	}
	if r.route.Listen.Protocol == v1alpha1.ProtocolGRPC && r.upstreamCA == nil {
		// Unencrypted HTTP/2 (h2c) to upstream gRPC server.
		var p http.Protocols
		p.SetUnencryptedHTTP2(true)
		tr.Protocols = &p
	}

	rp := &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(targetURL)
			if r.route.Listen.StripPathPrefix && len(r.allowedPaths) > 0 {
				pr.Out.URL.Path = StripMatchedPathPrefix(pr.Out.URL.Path, r.allowedPaths)
				pr.Out.URL.RawPath = ""
			}
			if r.route.Upstream.HostHeader == "consumer" {
				pr.Out.Host = pr.In.Host
			}
			// Apply upstream header stripping, optional identity forwarding, and credential
			// injection AFTER ReverseProxy strips hop-by-hop headers so a client cannot strip
			// injected credentials via Connection:.
			auth.StripSessionCookies(pr.Out)
			if upg := pr.Out.Header.Get("Upgrade"); upg != "" &&
				!strings.EqualFold(upg, "websocket") {
				pr.Out.Header.Del("Upgrade")
				pr.Out.Header.Del("Connection")
			}
			stripHeaders, _ := pr.In.Context().Value(inboundStripCtxKey{}).([]string)
			var principal *auth.Principal
			if p, ok := auth.PrincipalFromContext(pr.In.Context()); ok {
				principal = &p
			}
			r.upstreamPolicy.ApplyWithIdentity(pr.Out, stripHeaders, principal)
			// Strip W3C trace headers before untrusted overlays unless explicitly opted in.
			pr.Out.Header.Del("Traceparent")
			pr.Out.Header.Del("Tracestate")
			if r.telemetry.PropagateToUpstream() {
				r.telemetry.Propagator().
					Inject(pr.In.Context(), propagation.HeaderCarrier(pr.Out.Header))
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			auth.StripAuthSetCookies(resp.Header)
			if resp.StatusCode == http.StatusSwitchingProtocols &&
				strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
				if timer, ok := resp.Request.Context().Value(handshakeTimerKey{}).(*time.Timer); ok &&
					!timer.Stop() {
					return context.DeadlineExceeded
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			r.logger.Warn("upstream proxy error", "error", err)
			var maxBytesErr *http.MaxBytesError
			switch {
			case errors.As(err, &maxBytesErr):
				http.Error(w, "request entity too large", http.StatusRequestEntityTooLarge)
			case errors.Is(err, context.DeadlineExceeded) || errors.Is(context.Cause(req.Context()), context.DeadlineExceeded):
				http.Error(w, "gateway timeout", http.StatusGatewayTimeout)
			default:
				http.Error(w, "bad gateway", http.StatusBadGateway)
			}
		},
	}

	var altSvc string
	if altSvcPort > 0 {
		altSvc = fmt.Sprintf(`h3=":%d"; ma=2592000`, altSvcPort)
	}

	// The outer recorder handles responses that never reach forwarding (limits,
	// authentication middleware or dispatch). The inner path owns traced records.
	type recordedKey struct{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		recorded, _ := req.Context().Value(recordedKey{}).(*bool)
		start := time.Now()
		proxyIP := proxyIPString(source.ProxyIPFromContext(req.Context()))

		parentCtx := r.telemetry.Propagator().
			Extract(req.Context(), propagation.HeaderCarrier(req.Header))
		spanCtx, span := r.telemetry.Tracer().Start(
			parentCtx,
			"alcatraz.l7",
			trace.WithSpanKind(trace.SpanKindServer),
			trace.WithAttributes(
				attribute.String("alcatraz.cell", r.cellName),
				attribute.String("alcatraz.route", r.route.Name),
				attribute.String("alcatraz.protocol", string(r.route.Listen.Protocol)),
				attribute.String("http.request.method", req.Method),
				attribute.String("url.path", req.URL.Path),
			),
		)
		defer span.End()
		req = req.WithContext(spanCtx)

		if len(r.allowedHosts) > 0 {
			reqHost := NormalizeHost(req.Host)
			if req.TLS != nil && req.TLS.ServerName != "" &&
				NormalizeHost(req.TLS.ServerName) != reqHost {
				http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
				return
			}
			if _, ok := r.allowedHosts[reqHost]; !ok {
				http.Error(w, "unknown host", http.StatusNotFound)
				return
			}
		}
		if len(r.allowedPaths) > 0 || r.route.Listen.StripPathPrefix {
			if !IsSafePathForRouting(req) {
				http.Error(w, "invalid request path", http.StatusBadRequest)
				return
			}
		}
		if len(r.allowedPaths) > 0 && !MatchPathPrefixes(req.URL.Path, r.allowedPaths) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}

		var (
			identity      string
			stripHeaders  []string
			authPrincipal *auth.Principal
			err           error
		)
		if pa, ok := r.inboundAuth.(auth.PrincipalAuthenticator); ok {
			var p auth.Principal
			p, stripHeaders, err = pa.AuthenticatePrincipal(req)
			if err == nil && p.User != "" {
				identity = p.User
				authPrincipal = &p
			}
		} else {
			identity, stripHeaders, err = r.inboundAuth.Authenticate(req)
		}
		if err != nil {
			span.SetStatus(codes.Error, "unauthorized")
			span.SetAttributes(attribute.Int("http.response.status_code", http.StatusUnauthorized))
			if br, ok := r.inboundAuth.(auth.BasicRealmProvider); ok {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm=%q`, br.BasicRealm()))
			}
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			*recorded = true
			r.recordAudit(
				spanCtx,
				start,
				req,
				proxyIP,
				0,
				0,
				http.StatusUnauthorized,
				"auth_failed",
				"",
			)
			return
		}
		if identity == "" {
			if p, ok := auth.PrincipalFromContext(req.Context()); ok && p.User != "" {
				identity = p.User
			} else {
				identity = auth.OIDCIdentityFromContext(req.Context())
			}
		}
		if authPrincipal != nil {
			span.SetAttributes(attribute.String("alcatraz.identity", authPrincipal.User))
			spanCtx = auth.WithPrincipal(spanCtx, *authPrincipal)
		} else if identity != "" {
			span.SetAttributes(attribute.String("alcatraz.identity", identity))
			if _, hasPrincipal := auth.PrincipalFromContext(spanCtx); !hasPrincipal {
				spanCtx = auth.WithPrincipal(spanCtx, auth.Principal{
					User: identity,
				})
			}
		}

		// Keep the timeout until the transport confirms a WebSocket switch.
		upgrade := strings.EqualFold(req.Header.Get("Upgrade"), "websocket") &&
			req.ContentLength == 0
		if r.limits.readTimeout > 0 && req.ContentLength != 0 {
			rc := http.NewResponseController(w)
			_ = rc.SetReadDeadline(time.Now().Add(r.limits.readTimeout))
			defer func() { _ = rc.SetReadDeadline(time.Time{}) }()
		}
		if timeout := r.limits.requestTimeout; timeout > 0 {
			if upgrade {
				handshake, cancel := context.WithCancelCause(spanCtx)
				defer cancel(nil)
				timer := time.AfterFunc(timeout, func() { cancel(context.DeadlineExceeded) })
				defer timer.Stop()
				spanCtx = context.WithValue(handshake, handshakeTimerKey{}, timer)
			} else {
				var cancel context.CancelFunc
				spanCtx, cancel = context.WithTimeout(spanCtx, timeout)
				defer cancel()
			}
		}
		if limit := r.limits.maxRequestBodyBytes; limit > 0 {
			if req.ContentLength > limit {
				http.Error(w, "request entity too large", http.StatusRequestEntityTooLarge)
				return
			}
			req.Body = http.MaxBytesReader(w, req.Body, limit)
		}

		bodyCounter := &countingReadCloser{ReadCloser: req.Body}
		req.Body = bodyCounter
		req = req.WithContext(context.WithValue(spanCtx, inboundStripCtxKey{}, stripHeaders))

		cw := &countingResponseWriter{ResponseWriter: w, status: http.StatusOK}
		if altSvc != "" && req.ProtoMajor < 3 {
			cw.Header().Set("Alt-Svc", altSvc)
		}
		defer func() {
			reason := "ok"
			rec := recover()
			if rec != nil {
				reason = "aborted"
				span.SetStatus(codes.Error, "aborted")
			} else if cw.status >= 500 {
				span.SetStatus(codes.Error, http.StatusText(cw.status))
			}
			span.SetAttributes(
				attribute.Int("http.response.status_code", cw.status),
				attribute.Int64("alcatraz.bytes_in", bodyCounter.n),
				attribute.Int64("alcatraz.bytes_out", cw.bytesWritten),
			)
			*recorded = true
			r.recordAudit(
				spanCtx, start, req, proxyIP,
				bodyCounter.n, cw.bytesWritten, cw.status, reason, identity,
			)
			if rec != nil {
				panic(rec)
			}
		}()

		rp.ServeHTTP(cw, req)
	})

	var rootHandler http.Handler = handler
	if r.oidcAuth != nil {
		rootHandler = r.oidcAuth.Middleware(rootHandler)
	}
	if r.passwordAuth != nil {
		rootHandler = r.passwordAuth.Middleware(rootHandler)
	}
	// Enforce CrowdSec LAPI bans, per-IP rate limiting, and concurrency caps OUTSIDE
	// password/OIDC middleware so banned IPs and login floods cannot bypass configured limits.
	sem := make(chan struct{}, r.limits.maxConns)
	inner := rootHandler
	rootHandler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if cs, failClosed := r.getCrowdSec(); cs != nil {
			if ip, ok := source.AddrStringIP(req.RemoteAddr); ok &&
				cs.IsBannedWithPolicy(ip, failClosed) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
		if !r.rateLimiter.Allow(req.RemoteAddr) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		default:
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		inner.ServeHTTP(w, req)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		start := time.Now()
		recorded := false
		cw := &countingResponseWriter{ResponseWriter: w, status: http.StatusOK}
		rootHandler.ServeHTTP(
			cw,
			req.WithContext(context.WithValue(req.Context(), recordedKey{}, &recorded)),
		)
		if !recorded {
			proxyIP := proxyIPString(source.ProxyIPFromContext(req.Context()))
			r.recordAudit(
				req.Context(),
				start,
				req,
				proxyIP,
				0,
				cw.bytesWritten,
				cw.status,
				"middleware",
				"",
			)
		}
	}), tr.CloseIdleConnections
}

func (r *L7Route) Serve(ctx context.Context) error {
	r.mu.Lock()
	ln := r.listener
	udpPC := r.udpConn
	baseTLS := r.tlsCfg
	r.mu.Unlock()
	if ln == nil {
		return errors.New("l7 route listener not started")
	}

	serveCtx, cancelServe := context.WithCancel(ctx)
	defer cancelServe()

	altSvcPort := 0
	if udpPC != nil {
		if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
			altSvcPort = tcpAddr.Port
		}
	}
	rootHandler, closeIdle := r.BuildHandler(serveCtx, altSvcPort)
	defer closeIdle()

	srv := NewHTTPServer(serveCtx, rootHandler, r.limits.idle, r.limits.maxHeaderBytes)
	if r.route.Listen.Protocol == v1alpha1.ProtocolGRPC && !r.route.Listen.HasTLS() {
		var p http.Protocols
		p.SetHTTP1(true)
		p.SetUnencryptedHTTP2(true)
		srv.Protocols = &p
	}

	var h3Srv *http3.Server
	if udpPC != nil && baseTLS != nil {
		h3TLS := baseTLS.Clone()
		h3TLS.NextProtos = []string{http3.NextProtoH3}
		h3Srv = &http3.Server{
			Handler:        rootHandler,
			TLSConfig:      h3TLS,
			MaxHeaderBytes: r.limits.maxHeaderBytes,
			QUICConfig:     &quic.Config{MaxIdleTimeout: r.limits.idle},
		}
	}

	r.mu.Lock()
	r.server = srv
	r.h3Server = h3Srv
	r.mu.Unlock()

	if h3Srv != nil {
		go func() {
			if err := h3Srv.Serve(
				udpPC,
			); err != nil && !errors.Is(err, http.ErrServerClosed) &&
				!errors.Is(err, net.ErrClosed) {
				r.logger.Warn("http3 server error", "error", err)
			}
		}()
	}

	go func() {
		<-serveCtx.Done()
		sCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(sCtx); err != nil {
			_ = srv.Close()
		}
		if h3Srv != nil {
			_ = h3Srv.Close()
		}
		if udpPC != nil {
			_ = udpPC.Close()
		}
	}()

	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// NewHTTPServer returns an http.Server for proxying L7 traffic on a route listener: requests use
// ctx as their base context and carry PROXY/overlay identity from EnrichConnContext. WriteTimeout
// is deliberately never set so streaming gRPC, SSE, and WebSockets are not killed. A zero
// maxHeaderBytes uses net/http's default.
func NewHTTPServer(
	ctx context.Context,
	h http.Handler,
	idleTimeout time.Duration,
	maxHeaderBytes int,
) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ConnContext:       EnrichConnContext,
	}
}

// ReloadTLS triggers an immediate TLS certificate reload if this route uses file-backed TLS.
func (r *L7Route) ReloadTLS() error {
	if r.certReloader != nil {
		return r.certReloader.Reload()
	}
	return nil
}

// CertInfo returns leaf certificate metadata for file-backed TLS listeners.
func (r *L7Route) CertInfo() *tlsutil.CertInfo {
	if r.certReloader != nil {
		return r.certReloader.CertInfo()
	}
	return nil
}

func (r *L7Route) Close() error {
	r.mu.Lock()
	srv := r.server
	h3Srv := r.h3Server
	ln := r.listener
	udpPC := r.udpConn
	acmeStop := r.acmeStop
	r.mu.Unlock()
	if acmeStop != nil {
		acmeStop()
	}
	if h3Srv != nil {
		_ = h3Srv.Close()
	}
	if udpPC != nil {
		_ = udpPC.Close()
	}
	if srv != nil {
		sCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := srv.Shutdown(sCtx); err != nil {
			return srv.Close()
		}
		return nil
	}
	if ln != nil {
		return ln.Close()
	}
	return nil
}

// allowlistPacketConn drops UDP datagrams from peers outside the route's source CIDR allowlist.
type allowlistPacketConn struct {
	net.PacketConn
	allowlist *source.Allowlist
}

func (a *allowlistPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := a.PacketConn.ReadFrom(p)
		if err != nil {
			return 0, nil, err
		}
		if ip, ok := source.AddrIP(addr); ok && a.allowlist.Contains(ip) {
			return n, addr, nil
		}
	}
}

func (r *L7Route) recordAudit(
	ctx context.Context,
	start time.Time,
	req *http.Request,
	proxyIP string,
	bytesIn, bytesOut int64,
	status int,
	reason, identity string,
) {
	protocol := string(r.route.Listen.Protocol)
	recordConnEvent(ctx, r.metrics, r.auditor, protocol, strconv.Itoa(status), audit.Event{
		Cell:        r.cellName,
		Route:       r.route.Name,
		Source:      req.RemoteAddr,
		Proxy:       proxyIP,
		Upstream:    r.upstream,
		BytesIn:     bytesIn,
		BytesOut:    bytesOut,
		DurationMs:  time.Since(start).Milliseconds(),
		CloseReason: reason,
		Identity:    identity,
		Method:      req.Method,
		Path:        req.URL.Path,
		Status:      status,
	})
}

type countingResponseWriter struct {
	http.ResponseWriter
	status       int
	bytesWritten int64
}

func (w *countingResponseWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *countingResponseWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.bytesWritten += int64(n)
	return n, err
}

func (w *countingResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *countingResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, errors.New("hijacking not supported")
}

func (w *countingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

type countingReadCloser struct {
	io.ReadCloser
	n int64
}

func (r *countingReadCloser) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	r.n += int64(n)
	return n, err
}

// EnrichConnContext extracts PROXY protocol peer IP and verified overlay peer identity from a
// wrapped net.Conn and attaches them to the HTTP request context.
func EnrichConnContext(cCtx context.Context, c net.Conn) context.Context {
	cCtx = source.ConnContext(cCtx, c)
	if oc, ok := source.FindConn[*auth.OverlayIdentityConn](c); ok {
		if oc.Peer != nil {
			cCtx = auth.WithOverlayPeer(cCtx, oc.Peer)
		}
		if oc.Identity != "" {
			cCtx = auth.WithPrincipal(cCtx, OverlayPrincipal(oc.Identity, oc.Peer))
		}
	}
	return cCtx
}

// OverlayPrincipal builds the principal for an authorized overlay identity, carrying the peer's
// tags as groups.
func OverlayPrincipal(identity string, peer *driver.PeerIdentity) auth.Principal {
	var groups []string
	if peer != nil {
		groups = append([]string(nil), peer.Tags...)
	}
	return auth.Principal{User: identity, Groups: groups}
}

// OverlayPeerFromConn returns the verified overlay peer attached to c by an overlay-identity
// listener, unwrapping any NetConn() wrappers, or nil if there is none.
func OverlayPeerFromConn(c net.Conn) *driver.PeerIdentity {
	if oc, ok := source.FindConn[*auth.OverlayIdentityConn](c); ok {
		return oc.Peer
	}
	return nil
}

// proxyIPString formats an optional transport proxy IP for audit events.
func proxyIPString(ip netip.Addr, ok bool) string {
	if !ok {
		return ""
	}
	return ip.String()
}
