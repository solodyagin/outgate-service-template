package handlers

import (
	"net/http"
	"time"

	"github.com/gorilla/websocket"
	"github.com/solodyagin/outgate-sdk/delivery"
)

const BrowserSocketPath = "/protected/socket"

var browserSocketUpgrader = websocket.Upgrader{HandshakeTimeout: 5 * time.Second}

// browserSocket hands the protected connection to a bounded echo loop and
// returns as soon as the handshake is complete.
func browserSocket(w http.ResponseWriter, r *http.Request) {
	if _, ok := delivery.PublicUserSession(r.Context()); !ok {
		unauthenticated(w)
		return
	}
	conn, err := browserSocketUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(1024)
	go func() {
		defer conn.Close()
		for {
			kind, message, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if conn.SetWriteDeadline(time.Now().Add(5*time.Second)) != nil || conn.WriteMessage(kind, message) != nil {
				return
			}
		}
	}()
}
