package app

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"

	"github.com/gorilla/websocket"
	"github.com/solodyagin/outgate-sdk/client"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/transport/wss"
)

func TestMilestoneWSSFailurePolicy(t *testing.T) {
	for _, test := range []struct {
		name  string
		err   error
		code  client.Code
		retry bool
	}{
		{"socket disappeared", io.ErrUnexpectedEOF, client.TransportFailure, true},
		{"network dial failed", &net.OpError{Op: "dial", Err: errors.New("connection refused")}, client.TransportFailure, true},
		{"gateway shutdown", &websocket.CloseError{Code: websocket.CloseTryAgainLater}, client.TransportFailure, true},
		{"previous instance still cleaning up", &wss.Rejection{Nack: v1.RegisterNack{Code: "duplicate_instance", Retryable: true}}, client.TransportFailure, true},
		{"store temporarily unavailable", &wss.Rejection{Nack: v1.RegisterNack{Code: "state_unavailable", Retryable: true}}, client.TransportFailure, true},
		{"revoked by gateway", &websocket.CloseError{Code: 4003}, client.SecurityFailure, false},
		{"failed local security check", ErrSecurityState, client.SecurityFailure, false},
		{"failed TLS verification", &tls.CertificateVerificationError{Err: errors.New("test certificate mismatch")}, client.SecurityFailure, false},
		{"peer rejected TLS authentication", &net.OpError{Op: "remote error", Err: errors.New("TLS certificate required")}, client.TransportFailure, false},
		{"incompatible registration", &wss.Rejection{Nack: v1.RegisterNack{Code: "unsupported_protocol_version"}}, client.ProtocolFailure, false},
		{"upgrade rate limited", &wss.UpgradeError{StatusCode: http.StatusTooManyRequests}, client.TransportFailure, true},
		{"upgrade unavailable", &wss.UpgradeError{StatusCode: http.StatusServiceUnavailable}, client.TransportFailure, true},
		{"unauthenticated upgrade", &wss.UpgradeError{StatusCode: http.StatusUnauthorized}, client.SecurityFailure, false},
		{"forbidden upgrade", &wss.UpgradeError{StatusCode: http.StatusForbidden}, client.SecurityFailure, false},
		{"unsupported upgrade", &wss.UpgradeError{StatusCode: http.StatusBadRequest}, client.ProtocolFailure, false},
		{"malformed handshake", websocket.ErrBadHandshake, client.ProtocolFailure, false},
		{"invalid WSS frame", &websocket.CloseError{Code: 4004}, client.ProtocolFailure, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			code, retry := wssFailure(test.err)
			if code != test.code || retry != test.retry {
				t.Fatalf("got %s, retry=%t; want %s, retry=%t", code, retry, test.code, test.retry)
			}
		})
	}
}
