package source

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
)

type proxyIPCtxKey struct{}

// WithProxyIP attaches the verified L4 transport proxy IP (when PROXY protocol v2 was used) to ctx.
func WithProxyIP(ctx context.Context, ip netip.Addr) context.Context {
	if !ip.IsValid() {
		return ctx
	}
	return context.WithValue(ctx, proxyIPCtxKey{}, ip.Unmap())
}

// ProxyIPFromContext returns the verified L4 transport proxy IP attached to ctx, if PROXY v2 was
// used.
func ProxyIPFromContext(ctx context.Context) (netip.Addr, bool) {
	ip, ok := ctx.Value(proxyIPCtxKey{}).(netip.Addr)
	return ip, ok
}

// FindConn walks c's NetConn() wrapper chain and returns the first conn of type T.
func FindConn[T net.Conn](c net.Conn) (T, bool) {
	for c != nil {
		if t, ok := c.(T); ok {
			return t, true
		}
		u, ok := c.(interface{ NetConn() net.Conn })
		if !ok {
			break
		}
		c = u.NetConn()
	}
	var zero T
	return zero, false
}

// ExtractProxyIP returns the L4 transport proxy IP if c is, or wraps, a PROXY protocol v2
// ClientConn.
func ExtractProxyIP(c net.Conn) (netip.Addr, bool) {
	cc, ok := FindConn[*ClientConn](c)
	if !ok {
		return netip.Addr{}, false
	}
	ip := cc.ProxyIP()
	return ip, ip.IsValid()
}

// ConnContext is an http.Server ConnContext hook that attaches the transport proxy IP of c, if
// any, for ProxyIPFromContext.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	ip, _ := ExtractProxyIP(c)
	return WithProxyIP(ctx, ip)
}

var proxyV2Sig = [12]byte{
	0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
}

const (
	proxyHeaderReadTimeout = 5 * time.Second
	proxyVerifyWorkers     = 64
	proxyAcceptQueueSize   = 128
)

// ClientConn wraps a net.Conn with the validated client address (possibly from PROXY v2)
// and optional L4 proxy address for audit logging.
type ClientConn struct {
	net.Conn
	br         *bufio.Reader
	clientAddr net.Addr
	proxyIP    netip.Addr
}

func (c *ClientConn) Read(p []byte) (int, error) {
	if c.br != nil {
		return c.br.Read(p)
	}
	return c.Conn.Read(p)
}

func (c *ClientConn) RemoteAddr() net.Addr {
	if c.clientAddr != nil {
		return c.clientAddr
	}
	return c.Conn.RemoteAddr()
}

// CloseWrite forwards TCP half-close to the underlying connection when supported.
func (c *ClientConn) CloseWrite() error {
	type halfCloser interface {
		CloseWrite() error
	}
	if hc, ok := c.Conn.(halfCloser); ok {
		return hc.CloseWrite()
	}
	return nil
}

// ProxyIP returns the real L4 proxy IP when PROXY protocol v2 was used, or an invalid Addr.
func (c *ClientConn) ProxyIP() netip.Addr {
	return c.proxyIP
}

// NetConn returns the underlying net.Conn for wrapper traversal.
func (c *ClientConn) NetConn() net.Conn {
	return c.Conn
}

// Listener enforces source CIDR allowlists and optional PROXY protocol v2 on Accept().
type Listener struct {
	net.Listener
	allowlist      *Allowlist
	trustedProxies *Allowlist
	useProxyProto  bool

	ready     chan net.Conn
	done      chan struct{}
	closeOnce sync.Once
	acceptErr error
	errMu     sync.Mutex
}

// WrapListener wraps rawLn with source CIDR enforcement and optional PROXY v2 parsing.
func WrapListener(rawLn net.Listener, policy *v1alpha1.SourcePolicy) (*Listener, error) {
	if policy == nil || len(policy.CIDRs) == 0 {
		return nil, errors.New("source policy must have non-empty cidrs")
	}
	allow, err := ParseAllowlist(policy.CIDRs)
	if err != nil {
		return nil, err
	}
	l := &Listener{
		Listener:  rawLn,
		allowlist: allow,
	}
	if policy.ProxyProtocol != nil {
		tp, err := ParseAllowlist(policy.ProxyProtocol.TrustedProxies)
		if err != nil {
			return nil, fmt.Errorf("parse trustedProxies: %w", err)
		}
		l.trustedProxies = tp
		l.useProxyProto = true
		l.ready = make(chan net.Conn, proxyAcceptQueueSize)
		l.done = make(chan struct{})
		go l.proxyAcceptLoop()
	}
	return l, nil
}

// Close closes the underlying listener and stops background PROXY v2 verification.
func (l *Listener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		if l.done != nil {
			close(l.done)
		}
		err = l.Listener.Close()
	})
	return err
}

// Accept accepts the next connection that satisfies trustedProxies (if enabled) and sources.cidrs.
func (l *Listener) Accept() (net.Conn, error) {
	if !l.useProxyProto {
		for {
			raw, err := l.Listener.Accept()
			if err != nil {
				return nil, err
			}
			peerIP, ok := AddrIP(raw.RemoteAddr())
			if ok && l.allowlist.Contains(peerIP) {
				return &ClientConn{Conn: raw, clientAddr: raw.RemoteAddr()}, nil
			}
			_ = raw.Close()
		}
	}

	select {
	case conn, ok := <-l.ready:
		if ok {
			return conn, nil
		}
		l.errMu.Lock()
		err := l.acceptErr
		l.errMu.Unlock()
		if err != nil {
			return nil, err
		}
		return nil, net.ErrClosed
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *Listener) proxyAcceptLoop() {
	sem := make(chan struct{}, proxyVerifyWorkers)
	var wg sync.WaitGroup
	defer func() {
		wg.Wait()
		close(l.ready)
	}()

	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			l.errMu.Lock()
			l.acceptErr = err
			l.errMu.Unlock()
			return
		}

		// Fast-reject non-trustedProxies synchronously (no I/O) before spawning a worker.
		peerIP, ok := AddrIP(raw.RemoteAddr())
		if !ok || !l.trustedProxies.Contains(peerIP) {
			_ = raw.Close()
			continue
		}

		select {
		case sem <- struct{}{}:
		case <-l.done:
			_ = raw.Close()
			return
		default:
			_ = raw.Close()
			continue
		}

		wg.Add(1)
		go func(c net.Conn, pIP netip.Addr) {
			defer wg.Done()
			defer func() { <-sem }()

			verified, ok := l.verifyProxyV2(c, pIP)
			if !ok {
				_ = c.Close()
				return
			}
			select {
			case l.ready <- verified:
			case <-l.done:
				_ = verified.Close()
			}
		}(raw, peerIP)
	}
}

func (l *Listener) verifyProxyV2(raw net.Conn, peerIP netip.Addr) (net.Conn, bool) {
	_ = raw.SetReadDeadline(time.Now().Add(proxyHeaderReadTimeout))
	br := bufio.NewReader(raw)
	clientAddr, err := parseProxyV2Header(br, raw.RemoteAddr())
	_ = raw.SetReadDeadline(time.Time{})
	if err != nil {
		return nil, false
	}

	clientIP, ok := AddrIP(clientAddr)
	if !ok || !l.allowlist.Contains(clientIP) {
		return nil, false
	}

	return &ClientConn{
		Conn:       raw,
		br:         br,
		clientAddr: clientAddr,
		proxyIP:    peerIP,
	}, true
}

// parseProxyV2Header parses a binary PROXY protocol v2 header per HAProxy spec.
func parseProxyV2Header(r io.Reader, fallback net.Addr) (net.Addr, error) {
	var hdr [16]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("read proxy v2 header: %w", err)
	}
	for i := range proxyV2Sig {
		if hdr[i] != proxyV2Sig[i] {
			return nil, errors.New("invalid proxy v2 signature")
		}
	}
	verCmd := hdr[12]
	if verCmd>>4 != 2 {
		return nil, fmt.Errorf("unsupported proxy protocol version %d", verCmd>>4)
	}
	cmd := verCmd & 0x0F
	famProto := hdr[13]
	addrLen := int(binary.BigEndian.Uint16(hdr[14:16]))

	if addrLen > 4096 {
		return nil, fmt.Errorf("proxy v2 header length %d exceeds limit", addrLen)
	}
	payload := make([]byte, addrLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, fmt.Errorf("read proxy v2 payload: %w", err)
	}

	switch cmd {
	case 0x00: // LOCAL (e.g. health check)
		return fallback, nil
	case 0x01: // PROXY
	default:
		return nil, fmt.Errorf("unknown proxy v2 command 0x%x", cmd)
	}

	fam := famProto >> 4
	switch fam {
	case 0x1: // AF_INET
		if len(payload) < 12 {
			return nil, errors.New("truncated IPv4 proxy v2 address block")
		}
		srcIP := net.IP(append([]byte(nil), payload[0:4]...))
		srcPort := int(binary.BigEndian.Uint16(payload[8:10]))
		return &net.TCPAddr{IP: srcIP, Port: srcPort}, nil
	case 0x2: // AF_INET6
		if len(payload) < 36 {
			return nil, errors.New("truncated IPv6 proxy v2 address block")
		}
		srcIP := net.IP(append([]byte(nil), payload[0:16]...))
		srcPort := int(binary.BigEndian.Uint16(payload[32:34]))
		return &net.TCPAddr{IP: srcIP, Port: srcPort}, nil
	default:
		return nil, fmt.Errorf("unsupported proxy v2 address family 0x%x", fam)
	}
}

// AddrIP extracts a normalized netip.Addr from a net.Addr.
func AddrIP(addr net.Addr) (netip.Addr, bool) {
	if addr == nil {
		return netip.Addr{}, false
	}
	if tcpAddr, ok := addr.(*net.TCPAddr); ok {
		if ip, ok := netip.AddrFromSlice(tcpAddr.IP); ok {
			return ip.Unmap(), true
		}
	}
	if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
		return ap.Addr().Unmap(), true
	}
	return netip.Addr{}, false
}

// AddrStringIP extracts a normalized netip.Addr from a host:port or IP string (e.g.
// req.RemoteAddr).
func AddrStringIP(remoteAddr string) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(remoteAddr); err == nil {
		return ap.Addr().Unmap(), true
	}
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		if ip, err := netip.ParseAddr(host); err == nil {
			return ip.Unmap(), true
		}
	}
	if ip, err := netip.ParseAddr(remoteAddr); err == nil {
		return ip.Unmap(), true
	}
	return netip.Addr{}, false
}
