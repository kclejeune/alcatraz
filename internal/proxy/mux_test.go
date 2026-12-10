package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHostMux(t *testing.T) {
	mux := NewHostMux(map[string]http.Handler{
		"a.example.com": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("route-a"))
		}),
		"b.example.com": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("route-b"))
		}),
	})

	reqA := httptest.NewRequest(http.MethodGet, "https://A.Example.com:443/", nil)
	recA := httptest.NewRecorder()
	mux.ServeHTTP(recA, reqA)
	if recA.Code != http.StatusOK || recA.Body.String() != "route-a" {
		t.Fatalf("expected route-a, got %d %q", recA.Code, recA.Body.String())
	}

	reqUnknown := httptest.NewRequest(http.MethodGet, "https://other.example.com/", nil)
	recU := httptest.NewRecorder()
	mux.ServeHTTP(recU, reqUnknown)
	if recU.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown host, got %d", recU.Code)
	}
}
