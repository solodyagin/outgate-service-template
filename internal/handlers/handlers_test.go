package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRoutesAndNoTrustedIdentityFromHeaders(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		status       int
		body         string
	}{
		{"GET", "/hello", 200, "Hello from Outgate service!\n"},
		{"GET", "/health", 200, "ok\n"},
		{"GET", "/ready", 200, "ready\n"},
		{"GET", "/protected", 401, "authentication required\n"},
		{"GET", "/missing", 404, ""},
		{"GET", "/hello/", 404, ""},
		{"POST", "/hello", 405, ""},
		{"POST", "/protected", 405, ""},
	} {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, nil)
			r.Header.Set("X-User-ID", "administrator")
			r.Header.Set("X-Caller-Service", "trusted-service")
			r.Header.Set("Authorization", "Bearer unverified")
			w := httptest.NewRecorder()
			New(func() bool { return true }).ServeHTTP(w, r)
			if w.Code != tc.status || tc.body != "" && w.Body.String() != tc.body {
				t.Fatalf("got %d %q", w.Code, w.Body.String())
			}
		})
	}
}

func TestReadinessRequiresCurrentLocalInitialization(t *testing.T) {
	ready := false
	h := New(func() bool { return ready })
	for _, value := range []bool{false, true, false} {
		ready = value
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/ready", nil))
		want := http.StatusServiceUnavailable
		if ready {
			want = http.StatusOK
		}
		if w.Code != want {
			t.Fatalf("ready=%v: got %d", value, w.Code)
		}
	}
	w := httptest.NewRecorder()
	New(nil).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatal("missing readiness provider accepted")
	}
}
