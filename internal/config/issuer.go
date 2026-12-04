package config

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate-sdk/delivery"
	"github.com/solodyagin/outgate-sdk/httpsig"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

var ErrIssuerProfile = errors.New("service: issuer profile unavailable")

// IssuerProfile is an immutable startup snapshot, not an authorization result.
// Settings returns owned maps/CA pools. OS account/ACL and protected immutable
// parent directories are deployment responsibilities, as for transport files.
type IssuerProfile struct {
	settings   delegation.IssuerConfig
	headers    map[string]string
	validUntil time.Time
}

func (p IssuerProfile) Settings() (delegation.IssuerConfig, map[string]string, time.Time, error) {
	if p.settings.JWKS.Roots == nil || !time.Now().Before(p.validUntil) {
		return delegation.IssuerConfig{}, nil, time.Time{}, ErrIssuerProfile
	}
	c := p.settings
	c.Claims.Attributes = maps.Clone(c.Claims.Attributes)
	c.JWKS.Roots = c.JWKS.Roots.Clone()
	return c, maps.Clone(p.headers), p.validUntil, nil
}

// LoadIssuerProfile loads only a versioned production issuer/JWKS subprofile and
// explicit CA snapshot. It never fetches JWKS, initializes stores or starts a
// source. All references are deployment-controlled; errors contain no paths or
// parser details. Filesystem syscalls themselves cannot be interrupted by ctx.
func LoadIssuerProfile(ctx context.Context, name string) (IssuerProfile, error) {
	fail := func() (IssuerProfile, error) {
		if ctx != nil && ctx.Err() != nil {
			return IssuerProfile{}, errors.Join(ErrIssuerProfile, ctx.Err())
		}
		return IssuerProfile{}, ErrIssuerProfile
	}
	if ctx == nil || !issuerText(name) {
		return fail()
	}
	absolute, err := filepath.Abs(name)
	if err != nil {
		return fail()
	}
	data, err := readTransportFile(ctx, absolute, v1.MaxControlBytes)
	if err != nil {
		return fail()
	}
	defer clear(data)
	if v1.ValidateControlJSON(data) != nil {
		return fail()
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || len(fields) != 11 {
		return fail()
	}
	values := make(map[string]string, 9)
	for _, key := range []string{"profile", "mode", "issuer", "jwks_url", "ca_file", "clock_skew", "cache_ttl", "refresh_interval", "fetch_timeout"} {
		var value string
		if json.Unmarshal(fields[key], &value) != nil || !issuerText(value) {
			return fail()
		}
		values[key] = value
	}
	if values["profile"] != "outgate-template-issuer-v1" || values["mode"] != "production" {
		return fail()
	}
	claims, err := issuerStringMap(fields["claims"], 3, 19)
	if err != nil {
		return fail()
	}
	headers, err := issuerStringMap(fields["attribute_headers"], 0, 16)
	if err != nil {
		return fail()
	}
	attributes := maps.Clone(claims)
	for _, key := range []string{"user_id", "roles", "session_id"} {
		if claims[key] == "" {
			return fail()
		}
		delete(attributes, key)
	}
	if len(attributes) != len(headers) {
		return fail()
	}
	for key := range attributes {
		if headers[key] == "" {
			return fail()
		}
	}
	skew, err := time.ParseDuration(values["clock_skew"])
	if err != nil || skew < 0 || skew > 30*time.Second {
		return fail()
	}
	ttl, err := time.ParseDuration(values["cache_ttl"])
	if err != nil || ttl <= 0 || ttl > 5*time.Minute {
		return fail()
	}
	interval, err := time.ParseDuration(values["refresh_interval"])
	if err != nil || interval < 30*time.Second || interval > 2*time.Minute || interval >= ttl {
		return fail()
	}
	timeout, err := time.ParseDuration(values["fetch_timeout"])
	if err != nil || timeout <= 0 || timeout > 2*time.Second {
		return fail()
	}
	ca := values["ca_file"]
	if !filepath.IsAbs(ca) {
		ca = filepath.Join(filepath.Dir(absolute), ca)
	}
	roots, until, err := loadTransportRoots(ctx, ca)
	if err != nil {
		return fail()
	}
	c := delegation.IssuerConfig{Issuer: values["issuer"], Claims: delegation.ClaimMap{UserID: claims["user_id"], Roles: claims["roles"], SessionID: claims["session_id"], Attributes: attributes}, ClockSkew: skew, JWKS: delegation.JWKSConfig{URL: values["jwks_url"], Roots: roots, TTL: ttl, Timeout: timeout}, Interval: interval}
	// Reuse pinned SDK profile/mapping validators. These constructors and the
	// shutdown of their unused owner perform no I/O, callbacks or worker startup.
	validator, err := delegation.NewIssuer(c)
	if err != nil {
		return fail()
	}
	_, mappingErr := delivery.New(delivery.Config{Leg: httpsig.Gateway, JWT: validator.Verifier(), AttributeHeaders: headers})
	closeErr := validator.Shutdown(context.Background())
	if mappingErr != nil || closeErr != nil || ctx.Err() != nil || !time.Now().Before(until) {
		return fail()
	}
	return IssuerProfile{settings: c, headers: headers, validUntil: until}, nil
}

func issuerText(value string) bool {
	return value != "" && len(value) <= 4096 && utf8.ValidString(value) && strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}
func issuerStringMap(raw json.RawMessage, min, max int) (map[string]string, error) {
	if v1.ValidateControlJSON(raw) != nil {
		return nil, ErrIssuerProfile
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) < min || len(fields) > max {
		return nil, ErrIssuerProfile
	}
	result := make(map[string]string, len(fields))
	for key, entry := range fields {
		var value string
		if !issuerText(key) || len(key) > 128 || json.Unmarshal(entry, &value) != nil || !issuerText(value) || len(value) > 128 {
			return nil, ErrIssuerProfile
		}
		result[key] = value
	}
	return result, nil
}
