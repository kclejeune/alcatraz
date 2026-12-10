package proxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

// HostPathRoute binds a (host, path-prefix) pair to an HTTP handler inside HostMux.
type HostPathRoute struct {
	Host    string
	Path    string
	Handler http.Handler
}

type pathHandler struct {
	prefix  string
	handler http.Handler
}

// HostMux routes HTTP/HTTPS requests on a shared port to per-route handlers by Host header and
// longest path prefix.
type HostMux struct {
	hosts map[string][]pathHandler
}

// NewHostMux creates a HostMux from a map of hostnames to root ("/") handlers.
func NewHostMux(routes map[string]http.Handler) *HostMux {
	entries := make([]HostPathRoute, 0, len(routes))
	for host, h := range routes {
		entries = append(entries, HostPathRoute{Host: host, Path: "/", Handler: h})
	}
	return NewHostPathMux(entries)
}

// NewHostPathMux creates a HostMux supporting longest-path-prefix dispatch per host.
func NewHostPathMux(routes []HostPathRoute) *HostMux {
	m := make(map[string][]pathHandler)
	for _, rt := range routes {
		h := normalizeHost(rt.Host)
		p := normalizePathPrefix(rt.Path)
		m[h] = append(m[h], pathHandler{prefix: p, handler: rt.Handler})
	}
	for host := range m {
		sort.Slice(m[host], func(i, j int) bool {
			return len(m[host][i].prefix) > len(m[host][j].prefix)
		})
	}
	return &HostMux{hosts: m}
}

func (m *HostMux) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := normalizeHost(r.Host)
	if r.TLS != nil && r.TLS.ServerName != "" && normalizeHost(r.TLS.ServerName) != host {
		http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
		return
	}
	if !IsSafePathForRouting(r) {
		http.Error(w, "invalid request path", http.StatusBadRequest)
		return
	}
	entries, ok := m.hosts[host]
	if !ok {
		http.Error(w, "unknown host", http.StatusNotFound)
		return
	}
	for _, e := range entries {
		if pathMatchesPrefix(r.URL.Path, e.prefix) {
			e.handler.ServeHTTP(w, r)
			return
		}
	}
	http.Error(w, "not found", http.StatusNotFound)
}

// IsSafePathForRouting rejects ambiguous encoded path separators (%2f, %5c), backslashes, and
// dot-segments (.. or .) so path-prefix dispatch/authorization and upstream normalization cannot
// disagree.
func IsSafePathForRouting(r *http.Request) bool {
	escaped := strings.ToLower(r.URL.EscapedPath())
	if strings.Contains(escaped, "%2f") ||
		strings.Contains(escaped, "%5c") ||
		strings.Contains(r.URL.Path, "\\") ||
		strings.Contains(r.URL.Path, "//") ||
		strings.Contains(r.URL.Path, ";") {
		return false
	}
	for _, seg := range strings.Split(r.URL.Path, "/") {
		if seg == ".." || seg == "." {
			return false
		}
	}
	return true
}

// MatchPathPrefixes reports whether reqPath matches any normalized path prefix.
func MatchPathPrefixes(reqPath string, prefixes []string) bool {
	for _, p := range prefixes {
		if pathMatchesPrefix(reqPath, normalizePathPrefix(p)) {
			return true
		}
	}
	return false
}

// StripMatchedPathPrefix strips the longest matching non-root prefix from reqPath, preserving a
// leading slash (e.g., "/api/users" with "/api" -> "/users"; "/api" -> "/").
func StripMatchedPathPrefix(reqPath string, prefixes []string) string {
	var best string
	for _, p := range prefixes {
		np := normalizePathPrefix(p)
		if np == "/" {
			continue
		}
		if pathMatchesPrefix(reqPath, np) && len(np) > len(best) {
			best = np
		}
	}
	if best == "" {
		return reqPath
	}
	trimmed := strings.TrimPrefix(reqPath, best)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") {
		return "/" + trimmed
	}
	return trimmed
}

func normalizePathPrefix(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "/" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.TrimRight(p, "/")
}

func pathMatchesPrefix(reqPath, prefix string) bool {
	if prefix == "/" {
		return true
	}
	if reqPath == prefix {
		return true
	}
	return strings.HasPrefix(reqPath, prefix+"/")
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
