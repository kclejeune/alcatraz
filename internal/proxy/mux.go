package proxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// HostMux routes HTTP/HTTPS requests on a shared port to per-route handlers by Host header.
type HostMux struct {
	handlers map[string]http.Handler
}

// NewHostMux creates a HostMux from a map of lowercased hostnames to handlers.
func NewHostMux(routes map[string]http.Handler) *HostMux {
	m := make(map[string]http.Handler, len(routes))
	for host, h := range routes {
		m[normalizeHost(host)] = h
	}
	return &HostMux{handlers: m}
}

func (m *HostMux) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := normalizeHost(r.Host)
	if r.TLS != nil && r.TLS.ServerName != "" && normalizeHost(r.TLS.ServerName) != host {
		http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
		return
	}
	if h, ok := m.handlers[host]; ok {
		h.ServeHTTP(w, r)
		return
	}
	http.Error(w, "unknown host", http.StatusNotFound)
}

func normalizeHost(hostport string) string {
	hostport = strings.TrimSpace(hostport)
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		hostport = host
	}
	return strings.ToLower(strings.TrimSuffix(hostport, "."))
}

// SNIRouteHandler handles an accepted TLS-passthrough connection whose ClientHello has already
// been peeked and matched to a specific SNI route.
type SNIRouteHandler func(ctx context.Context, conn net.Conn)

// SNIMux dispatches TLS-passthrough connections on a shared port by ClientHello SNI without
// terminating TLS.
type SNIMux struct {
	routes map[string]SNIRouteHandler
}

// NewSNIMux constructs an SNIMux mapping lowercased SNI hostnames to handlers.
func NewSNIMux(routes map[string]SNIRouteHandler) *SNIMux {
	m := make(map[string]SNIRouteHandler, len(routes))
	for sni, h := range routes {
		m[strings.ToLower(strings.TrimSpace(sni))] = h
	}
	return &SNIMux{routes: m}
}

// Dispatch peeks the TLS ClientHello SNI from conn and invokes the matching handler, closing conn
// if SNI is missing or unlisted.
func (m *SNIMux) Dispatch(ctx context.Context, conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(sniReadTimeout))
	sni, prefix, err := readClientHelloSNI(conn)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		_ = conn.Close()
		return
	}
	h, ok := m.routes[strings.ToLower(sni)]
	if !ok {
		_ = conn.Close()
		return
	}
	h(ctx, &prefixConn{Conn: conn, reader: io.MultiReader(bytes.NewReader(prefix), conn)})
}

type prefixConn struct {
	net.Conn
	reader io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (c *prefixConn) NetConn() net.Conn {
	return c.Conn
}

func (c *prefixConn) CloseWrite() error {
	type halfCloser interface {
		CloseWrite() error
	}
	if hc, ok := c.Conn.(halfCloser); ok {
		return hc.CloseWrite()
	}
	return nil
}
