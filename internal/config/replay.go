package config

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/solodyagin/outgate-sdk/httpsig"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/replay"
)

var ErrReplayConfig = errors.New("service: invalid replay profile")

// LoadReplayProfile reads a dedicated SQLite replay profile. Expected epoch must
// come from independently provisioned trusted state, never from this file or a
// newly generated startup default. No DB is created or opened here.
func LoadReplayProfile(ctx context.Context, name string, expectedEpoch [32]byte) (replay.SQLiteConfig, error) {
	fail := func() (replay.SQLiteConfig, error) {
		if ctx != nil && ctx.Err() != nil {
			return replay.SQLiteConfig{}, errors.Join(ErrReplayConfig, ctx.Err())
		}
		return replay.SQLiteConfig{}, ErrReplayConfig
	}
	if ctx == nil || expectedEpoch == [32]byte{} || name == "" {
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
	if json.Unmarshal(data, &fields) != nil || len(fields) != 8 {
		return fail()
	}
	names := []string{"profile", "driver", "path", "namespace", "capacity", "caller_capacity", "admitted_rps", "admitted_burst"}
	values := make(map[string]string, len(names))
	for _, key := range names {
		var value string
		if json.Unmarshal(fields[key], &value) != nil || value == "" || len(value) > 4096 || !utf8.ValidString(value) || strings.TrimSpace(value) != value || strings.ContainsFunc(value, unicode.IsControl) {
			return fail()
		}
		values[key] = value
	}
	if values["profile"] != "outgate-template-replay-v1" || values["driver"] != "sqlite" {
		return fail()
	}
	counters := make([]int64, 4)
	for i, key := range []string{"capacity", "caller_capacity", "admitted_rps", "admitted_burst"} {
		n, err := strconv.ParseInt(values[key], 10, 64)
		if err != nil || n < 0 || strconv.FormatInt(n, 10) != values[key] {
			return fail()
		}
		counters[i] = n
	}
	path := values["path"]
	if !filepath.IsAbs(path) {
		path = filepath.Join(filepath.Dir(absolute), path)
	}
	c := replay.SQLiteConfig{Path: path, Namespace: values["namespace"], Epoch: expectedEpoch, Capacity: counters[0], CallerCapacity: counters[1], AdmittedRPS: counters[2], AdmittedBurst: counters[3]}
	// The public SDK performs these checks again during Initialize/Open. Keep the
	// startup profile validation pure and use the same overflow-safe quota bound.
	if !validReplaySettings(c) || ctx.Err() != nil {
		return fail()
	}
	return c, nil
}

func validReplaySettings(c replay.SQLiteConfig) bool {
	return c.Path != "" && !strings.HasPrefix(filepath.ToSlash(c.Path), "//") && httpsig.ValidReplayNamespace(c.Namespace) && c.Epoch != [32]byte{} && c.AdmittedRPS > 0 && c.AdmittedBurst >= 0 && c.Capacity >= c.AdmittedBurst && c.AdmittedRPS <= (c.Capacity-c.AdmittedBurst)/150 && c.CallerCapacity > 0 && c.CallerCapacity < c.Capacity
}
