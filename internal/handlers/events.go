package handlers

import (
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/solodyagin/outgate-sdk/delivery"
)

const BrowserEventsPath = "/protected/events"

// AuthenticateSession binds the verified browser JWT for SDK renewal.
func (a *Access) AuthenticateSession(r *http.Request) error {
	user, identity, status := a.verifyAccessToken(r)
	switch status {
	case http.StatusOK:
		if !slices.Contains(user.Roles, "reader") {
			return delivery.ErrForbidden
		}
	case http.StatusUnauthorized:
		return delivery.ErrDelivery
	default:
		return delivery.ErrUnavailable
	}
	return delivery.BindUserSession(r.Context(), identity)
}

func browserEvents(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if _, ok := delivery.PublicUserSession(ctx); !ok {
		unauthenticated(w)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	controller := http.NewResponseController(w)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if _, err := io.WriteString(w, "event: heartbeat\ndata: ready\n\n"); err != nil || controller.Flush() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
