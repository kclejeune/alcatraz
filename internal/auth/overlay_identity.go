package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/driver"
)

const (
	overlayWhoIsWorkers = 16
	overlayWhoIsTimeout = 3 * time.Second
)

// OverlayIdentityAuthorizer validates verified overlay peer identities against allowlists.
type OverlayIdentityAuthorizer struct {
	users map[string]struct{}
	nodes map[string]struct{}
	tags  map[string]struct{}
}

// NewOverlayIdentityAuthorizer builds an authorizer from OverlayIdentityAuthConfig.
func NewOverlayIdentityAuthorizer(
	cfg *v1alpha1.OverlayIdentityAuthConfig,
) (*OverlayIdentityAuthorizer, error) {
	if cfg == nil {
		return nil, errors.New("overlayIdentity requires at least one allowlist entry")
	}
	a := &OverlayIdentityAuthorizer{
		users: make(map[string]struct{}, len(cfg.AllowedUsers)),
		nodes: make(map[string]struct{}, len(cfg.AllowedNodes)),
		tags:  make(map[string]struct{}, len(cfg.AllowedTags)),
	}
	for _, u := range cfg.AllowedUsers {
		u = normalizeUser(u)
		if u == "" {
			return nil, errors.New("overlayIdentity.allowedUsers contains empty entry")
		}
		a.users[u] = struct{}{}
	}
	for _, n := range cfg.AllowedNodes {
		n = normalizeOverlayNode(n)
		if n == "" {
			return nil, errors.New("overlayIdentity.allowedNodes contains empty entry")
		}
		a.nodes[n] = struct{}{}
	}
	for _, t := range cfg.AllowedTags {
		t = strings.TrimSpace(t)
		if t == "" {
			return nil, errors.New("overlayIdentity.allowedTags contains empty entry")
		}
		a.tags[t] = struct{}{}
	}
	if len(a.users) == 0 && len(a.nodes) == 0 && len(a.tags) == 0 {
		return nil, errors.New("overlayIdentity requires at least one non-empty allowlist entry")
	}
	return a, nil
}

// Authorize returns the canonical audit identity string if peer matches any allowlist entry.
func (a *OverlayIdentityAuthorizer) Authorize(peer *driver.PeerIdentity) (string, error) {
	if peer == nil {
		return "", errors.New("missing overlay peer identity")
	}
	if u := normalizeUser(peer.User); u != "" {
		if _, ok := a.users[u]; ok {
			return "user:" + u, nil
		}
	}
	if n := normalizeOverlayNode(peer.NodeName); n != "" {
		if _, ok := a.nodes[n]; ok {
			return "node:" + n, nil
		}
	}
	for _, tag := range peer.Tags {
		tag = strings.TrimSpace(tag)
		if tag == "" {
			continue
		}
		if _, ok := a.tags[tag]; ok {
			return "tag:" + tag, nil
		}
	}
	return "", fmt.Errorf(
		"overlay peer (user=%q node=%q) is not in allowed overlayIdentity lists",
		peer.User,
		peer.NodeName,
	)
}

// normalizeOverlayNode canonicalizes a node name (case-insensitive, trailing dot ignored) so
// config entries and peer identities compare equal.
func normalizeOverlayNode(n string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
}

type overlayPeerCtxKey struct{}

// WithOverlayPeer attaches a verified overlay PeerIdentity to ctx.
func WithOverlayPeer(ctx context.Context, peer *driver.PeerIdentity) context.Context {
	return context.WithValue(ctx, overlayPeerCtxKey{}, peer)
}

// OverlayPeerFromContext extracts a verified overlay PeerIdentity from ctx, if present.
func OverlayPeerFromContext(ctx context.Context) *driver.PeerIdentity {
	p, _ := ctx.Value(overlayPeerCtxKey{}).(*driver.PeerIdentity)
	return p
}

// OverlayIdentityConn wraps a net.Conn with the verified overlay peer identity.
type OverlayIdentityConn struct {
	net.Conn
	Identity string
	Peer     *driver.PeerIdentity
}

// NetConn returns the underlying net.Conn for wrapper traversal.
func (c *OverlayIdentityConn) NetConn() net.Conn {
	return c.Conn
}

// PeerIdentityFromConn extracts the verified overlay identity from a wrapped connection.
func PeerIdentityFromConn(c net.Conn) (string, bool) {
	if oc, ok := c.(*OverlayIdentityConn); ok {
		return oc.Identity, true
	}
	return "", false
}

// OverlayIdentityListener verifies WhoIs peer identity asynchronously using a bounded worker pool
// so slow or unauthorized peers cannot head-of-line block Accept().
type OverlayIdentityListener struct {
	net.Listener
	whois  driver.OverlayListener
	authz  *OverlayIdentityAuthorizer
	logger *slog.Logger

	ready  chan net.Conn
	errCh  chan error
	closed chan struct{}
	once   sync.Once
}

// WrapOverlayWhoIsOnly wraps ln with bounded async WhoIs resolution without enforcing a single
// route's allowlist at accept time, allowing shared-port multiplexers to enforce per-route
// OverlayIdentityAuthorizer policies after Host/Path or SNI dispatch.
func WrapOverlayWhoIsOnly(
	ln net.Listener,
	whois driver.OverlayListener,
	logger *slog.Logger,
) (*OverlayIdentityListener, error) {
	if whois == nil {
		return nil, errors.New("overlay listener driver is nil")
	}
	return newOverlayIdentityListener(ln, whois, nil, logger), nil
}

// WrapOverlayListener wraps ln with bounded async on-accept overlay peer identity verification.
func WrapOverlayListener(
	ln net.Listener,
	whois driver.OverlayListener,
	cfg *v1alpha1.OverlayIdentityAuthConfig,
	logger *slog.Logger,
) (*OverlayIdentityListener, error) {
	authz, err := NewOverlayIdentityAuthorizer(cfg)
	if err != nil {
		return nil, err
	}
	return newOverlayIdentityListener(ln, whois, authz, logger), nil
}

// newOverlayIdentityListener builds the listener and starts its accept loop. A nil authz resolves
// WhoIs without enforcing an allowlist.
func newOverlayIdentityListener(
	ln net.Listener,
	whois driver.OverlayListener,
	authz *OverlayIdentityAuthorizer,
	logger *slog.Logger,
) *OverlayIdentityListener {
	if logger == nil {
		logger = slog.Default()
	}
	l := &OverlayIdentityListener{
		Listener: ln,
		whois:    whois,
		authz:    authz,
		logger:   logger,
		ready:    make(chan net.Conn, overlayWhoIsWorkers),
		errCh:    make(chan error, 1),
		closed:   make(chan struct{}),
	}
	go l.acceptLoop()
	return l
}

func (l *OverlayIdentityListener) acceptLoop() {
	sem := make(chan struct{}, overlayWhoIsWorkers)
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			select {
			case l.errCh <- err:
			default:
			}
			return
		}
		select {
		case sem <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-sem }()
				l.verify(c)
			}(conn)
		default:
			l.logger.Warn(
				"overlay whois worker pool saturated; dropping connection",
				"remote",
				conn.RemoteAddr(),
			)
			_ = conn.Close()
		}
	}
}

func (l *OverlayIdentityListener) verify(conn net.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), overlayWhoIsTimeout)
	peer, err := l.whois.WhoIs(ctx, conn.RemoteAddr().String())
	cancel()
	if err != nil {
		l.logger.Warn(
			"overlay whois failed; closing connection",
			"remote",
			conn.RemoteAddr(),
			"error",
			err,
		)
		_ = conn.Close()
		return
	}
	var identity string
	if l.authz != nil {
		identity, err = l.authz.Authorize(peer)
		if err != nil {
			l.logger.Warn("overlay peer rejected", "remote", conn.RemoteAddr(), "error", err)
			_ = conn.Close()
			return
		}
	}
	wrapped := &OverlayIdentityConn{
		Conn:     conn,
		Identity: identity,
		Peer:     peer,
	}
	select {
	case l.ready <- wrapped:
	case <-l.closed:
		_ = conn.Close()
	}
}

// Accept returns the next verified overlay connection.
func (l *OverlayIdentityListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.ready:
		return conn, nil
	case err := <-l.errCh:
		return nil, err
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// Close closes the underlying listener and stops dispatching connections.
func (l *OverlayIdentityListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return l.Listener.Close()
}
