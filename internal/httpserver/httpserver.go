// Package httpserver holds hardening shared by Alcatraz's own (non-proxy) HTTP listeners.
package httpserver

import (
	"net/http"
	"time"
)

const maxEndpointRequests = 32

// LimitConcurrency serves at most maxActive requests at a time and answers 503 beyond that.
func LimitConcurrency(h http.Handler, maxActive int) http.Handler {
	sem := make(chan struct{}, maxActive)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		default:
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// NewEndpoint returns a server for the source-scoped but unauthenticated health and metrics
// listeners, with strict timeouts, a concurrency cap, and non-cacheable responses.
func NewEndpoint(h http.Handler) *http.Server {
	limited := LimitConcurrency(h, maxEndpointRequests)
	return &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Cache-Control", "no-store")
			limited.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}
