package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
)

func TestIPRateLimiter(t *testing.T) {
	rl := newIPRateLimiter(&v1alpha1.RateLimitSpec{
		RequestsPerSecond: 1,
		Burst:             2,
	})
	if !rl.Allow("192.168.10.1:12345") || !rl.Allow("192.168.10.1:12346") {
		t.Fatal("expected first two burst requests from IP1 to be allowed")
	}
	if rl.Allow("192.168.10.1:12347") {
		t.Fatal("expected third immediate request from IP1 to be rate limited")
	}
	if !rl.Allow("192.168.10.2:12345") {
		t.Fatal("expected distinct IP2 to have independent bucket")
	}
}

func TestHostPathMux_LongestPrefix(t *testing.T) {
	mux := NewHostPathMux([]HostPathRoute{
		{
			Host: "app.example.com",
			Path: "/",
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("frontend"))
			}),
		},
		{
			Host: "app.example.com",
			Path: "/api",
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("api"))
			}),
		},
	})

	cases := []struct {
		path string
		want string
	}{
		{"/", "frontend"},
		{"/dashboard", "frontend"},
		{"/api", "api"},
		{"/api/v1/users", "api"},
		{"/apiv2", "frontend"}, // must not match /api prefix without segment boundary
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com"+tc.path, nil)
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != tc.want {
			t.Fatalf(
				"path %q: got %d %q, want 200 %q",
				tc.path,
				rec.Code,
				rec.Body.String(),
				tc.want,
			)
		}
	}
}
