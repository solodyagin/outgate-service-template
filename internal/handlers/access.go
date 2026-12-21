package handlers

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/golang-jwt/jwt/v5"
	"github.com/solodyagin/outgate-sdk/client"
	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/delivery"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

// Access authenticates the milestone's application access-token profile.
// The key and audience are supplied by the deployment, independent of delivery JWT.
type Access struct {
	parser *jwt.Parser
	key    *rsa.PublicKey
	until  time.Time
	check  func(context.Context, delegation.Identity) (time.Time, error)
}

func NewAccess(issuer string, key *rsa.PublicKey, until time.Time, check func(context.Context, delegation.Identity) (time.Time, error)) *Access {
	return &Access{
		parser: jwt.NewParser(jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(issuer), jwt.WithAudience("demo"),
			jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithStrictDecoding()),
		key: key, until: until, check: check,
	}
}

type accessClaims struct {
	jwt.RegisteredClaims
	SessionID string   `json:"sid"`
	ClientID  string   `json:"client_id"`
	Roles     []string `json:"roles"`
}

func (a *Access) protected(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if verified, _, signed := delivery.FromContext(ctx); signed {
		user, ok := verified.User()
		if !ok {
			unauthenticated(w)
			return
		}
		ctx = client.WithUserContext(ctx, user)
	} else {
		if a == nil {
			unauthenticated(w)
			return
		}
		user, until, status := a.authenticate(r)
		switch status {
		case http.StatusUnauthorized:
			unauthenticated(w)
			return
		case http.StatusForbidden:
			reply(w, status, "access denied\n")
			return
		case http.StatusServiceUnavailable:
			reply(w, status, "authentication unavailable\n")
			return
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, until)
		defer cancel()
		ctx = client.WithUserContext(ctx, user)
	}
	user, ok := client.UserContextFromContext(ctx)
	if ctx.Err() != nil {
		reply(w, http.StatusServiceUnavailable, "authentication unavailable\n")
		return
	}
	if !ok || !slices.Contains(user.Roles, "reader") {
		reply(w, http.StatusForbidden, "access denied\n")
		return
	}
	reply(w, http.StatusOK, "protected route\n")
}

func unauthenticated(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	reply(w, http.StatusUnauthorized, "authentication required\n")
}

func (a *Access) authenticate(r *http.Request) (delegation.User, time.Time, int) {
	bad := func(status int) (delegation.User, time.Time, int) { return delegation.User{}, time.Time{}, status }
	user, id, status := a.verifyAccessToken(r)
	if status != http.StatusOK {
		return bad(status)
	}
	until, err := a.check(r.Context(), id)
	if errors.Is(err, delivery.ErrForbidden) {
		return bad(http.StatusForbidden)
	}
	if err != nil {
		return bad(http.StatusServiceUnavailable)
	}
	for _, bound := range []time.Time{a.until, id.ExpiresAt} {
		if bound.Before(until) {
			until = bound
		}
	}
	if !time.Now().Before(until) {
		return bad(http.StatusServiceUnavailable)
	}
	return user, until, http.StatusOK
}

func (a *Access) verifyAccessToken(r *http.Request) (delegation.User, delegation.Identity, int) {
	bad := func(status int) (delegation.User, delegation.Identity, int) {
		return delegation.User{}, delegation.Identity{}, status
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 || len(values[0]) > 7+delegation.MaxTokenBytes {
		return bad(http.StatusUnauthorized)
	}
	scheme, raw, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || !accessJSON(raw) {
		return bad(http.StatusUnauthorized)
	}
	if !time.Now().Before(a.until) || r.Context().Err() != nil {
		return bad(http.StatusServiceUnavailable)
	}
	var claims accessClaims
	token, err := a.parser.ParseWithClaims(raw, &claims, func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodRS256 || token.Header["typ"] != "at+jwt" || token.Header["kid"] != "access-1" {
			return nil, jwt.ErrTokenUnverifiable
		}
		for _, name := range []string{"crit", "b64", "jku", "jwk", "x5u", "x5c"} {
			if _, present := token.Header[name]; present {
				return nil, jwt.ErrTokenUnverifiable
			}
		}
		return a.key, nil
	})
	if err != nil || !token.Valid || len(claims.Audience) != 1 || claims.IssuedAt == nil || claims.ExpiresAt == nil ||
		!claims.IssuedAt.Before(claims.ExpiresAt.Time) || claims.ExpiresAt.Sub(claims.IssuedAt.Time) > 5*time.Minute ||
		claims.ClientID != "browser" || !accessID(claims.SessionID) || !accessID(claims.ID) || claims.Roles == nil {
		return bad(http.StatusUnauthorized)
	}
	user, err := delegation.CopyUser(delegation.User{ID: claims.Subject, Roles: claims.Roles})
	if err != nil {
		return bad(http.StatusUnauthorized)
	}
	return user, delegation.Identity{
		Issuer: claims.Issuer, Subject: claims.Subject, Actor: claims.ClientID, Target: "demo",
		KeyID: "access-1", SessionID: claims.SessionID, TokenID: claims.ID,
		IssuedAt: claims.IssuedAt.Time, ExpiresAt: claims.ExpiresAt.Time,
	}, http.StatusOK
}

func accessID(value string) bool {
	return value != "" && len(value) <= 128 && !strings.ContainsFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	})
}

func accessJSON(token string) bool {
	header, rest, ok := strings.Cut(token, ".")
	claims, _, complete := strings.Cut(rest, ".")
	if !ok || !complete || len(header) > 1366 {
		return false
	}
	for i, part := range []string{header, claims} {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(part)
		if err != nil || len(raw) == 0 || raw[0] != '{' || v1.ValidateControlJSON(raw) != nil {
			return false
		}
		if i == 1 {
			var fields map[string]json.RawMessage
			if json.Unmarshal(raw, &fields) != nil {
				return false
			}
			for name := range fields {
				switch name {
				case "iss", "sub", "aud", "exp", "iat", "nbf", "jti", "sid", "client_id", "roles":
				default:
					return false
				}
			}
		}
	}
	return true
}
