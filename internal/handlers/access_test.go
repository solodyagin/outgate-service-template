package handlers

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/delivery"
)

func TestProtectedAccessJWT(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://issuer.outgate.test"
	now := time.Now().Truncate(time.Second)
	for _, test := range []struct {
		name     string
		edit     func(*jwt.Token, jwt.MapClaims)
		checkErr error
		status   int
	}{
		{name: "verified reader", status: 200},
		{name: "role denied", edit: func(_ *jwt.Token, c jwt.MapClaims) { c["roles"] = []string{"guest"} }, status: 403},
		{name: "revoked session", checkErr: delivery.ErrForbidden, status: 403},
		{name: "unavailable revocations", checkErr: errors.New("unavailable"), status: 503},
		{name: "expired", edit: func(_ *jwt.Token, c jwt.MapClaims) { c["exp"] = now.Unix() - 1 }, status: 401},
		{name: "future issuance", edit: func(_ *jwt.Token, c jwt.MapClaims) { c["iat"] = now.Unix() + 30 }, status: 401},
		{name: "multiple audiences", edit: func(_ *jwt.Token, c jwt.MapClaims) { c["aud"] = []string{"demo", "other"} }, status: 401},
		{name: "issuer alias", edit: func(_ *jwt.Token, c jwt.MapClaims) { c["ISS"] = issuer }, status: 401},
		{name: "different issuer", edit: func(_ *jwt.Token, c jwt.MapClaims) { c["iss"] = "https://other.invalid" }, status: 401},
		{name: "wrong profile", edit: func(token *jwt.Token, _ jwt.MapClaims) { token.Header["typ"] = "outgate-delegation+jwt" }, status: 401},
		{name: "wrong key id", edit: func(token *jwt.Token, _ jwt.MapClaims) { token.Header["kid"] = "delegation-1" }, status: 401},
		{name: "token key location", edit: func(token *jwt.Token, _ jwt.MapClaims) { token.Header["jku"] = "https://other.invalid/jwks" }, status: 401},
	} {
		t.Run(test.name, func(t *testing.T) {
			claims := jwt.MapClaims{
				"iss": issuer, "sub": "verified-user", "aud": "demo", "iat": now.Unix(),
				"exp": now.Unix() + 120, "sid": "session", "jti": "token", "client_id": "browser", "roles": []string{"reader"},
			}
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
			token.Header["typ"], token.Header["kid"] = "at+jwt", "access-1"
			if test.edit != nil {
				test.edit(token, claims)
			}
			raw, err := token.SignedString(key)
			if err != nil {
				t.Fatal(err)
			}
			checks := 0
			access := NewAccess(issuer, &key.PublicKey, now.Add(3*time.Minute), func(_ context.Context, id delegation.Identity) (time.Time, error) {
				checks++
				if id.Issuer != issuer || id.Subject != "verified-user" || id.Actor != "browser" ||
					id.Target != "demo" || id.SessionID != "session" || id.TokenID != "token" || id.KeyID != "access-1" {
					t.Fatal("revocation lookup was not bound to verified access claims")
				}
				return now.Add(time.Minute), test.checkErr
			})
			r := httptest.NewRequest(http.MethodGet, "/protected", nil)
			r.Header.Set("Authorization", "Bearer "+raw)
			r.Header.Set("X-User-Roles", "[\"reader\"]")
			w := httptest.NewRecorder()
			NewWithAccess(nil, access).ServeHTTP(w, r)
			if w.Code != test.status || (checks == 0) != (test.status == 401) {
				t.Fatalf("got status %d and %d revocation checks, want %d", w.Code, checks, test.status)
			}
		})
	}
}
