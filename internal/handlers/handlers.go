// Package handlers contains application routes using local, unmounted paths.
package handlers

import (
	"io"
	"net/http"
)

// New returns the local application mux. Ready describes local initialization,
// not gateway registration, security freshness or tunnel availability.
func New(ready func() bool) http.Handler {
	return NewWithAccess(ready, nil)
}

func NewWithAccess(ready func() bool, access *Access) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /hello", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, http.StatusOK, "Hello from Outgate service!\n")
	})
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, http.StatusOK, "ok\n")
	})
	mux.HandleFunc("GET /ready", func(w http.ResponseWriter, _ *http.Request) {
		if ready == nil || !ready() {
			reply(w, http.StatusServiceUnavailable, "not ready\n")
			return
		}
		reply(w, http.StatusOK, "ready\n")
	})
	mux.HandleFunc("GET /protected", access.protected)
	if access != nil {
		mux.HandleFunc("GET "+BrowserEventsPath, browserEvents)
		mux.HandleFunc("GET "+BrowserSocketPath, browserSocket)
	}
	return mux
}

func reply(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}
