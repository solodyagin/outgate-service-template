package config

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/solodyagin/outgate-sdk/replay"
)

func replayProfile() map[string]string {
	return map[string]string{"profile": "outgate-template-replay-v1", "driver": "sqlite", "path": "state/replay.db", "namespace": "reports-1", "capacity": "1000", "caller_capacity": "500", "admitted_rps": "5", "admitted_burst": "100"}
}
func writeReplayProfile(t *testing.T, fields map[string]string) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "replay.json")
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	writeTransportTestFile(t, name, b)
	return name
}
func TestReplayProfileRetainsIndependentEpochAndDoesNotCreateDB(t *testing.T) {
	name := writeReplayProfile(t, replayProfile())
	epoch := [32]byte{1}
	c, err := LoadReplayProfile(t.Context(), name, epoch)
	if err != nil {
		t.Fatal(err)
	}
	if c.Epoch != epoch || c.Path != filepath.Join(filepath.Dir(name), "state", "replay.db") || c.Namespace != "reports-1" || c.Capacity != 1000 || c.CallerCapacity != 500 || c.AdmittedRPS != 5 || c.AdmittedBurst != 100 {
		t.Fatal("wrong replay snapshot")
	}
	if _, err := os.Stat(c.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("profile loading created state")
	}
	if _, err := replay.OpenSQLite(t.Context(), c); err == nil {
		t.Fatal("missing state was initialized")
	}
	if _, err := os.Stat(c.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("open recreated missing state")
	}
}
func TestReplayProfileRejectsInvalidQuotasAndUntrustedEpoch(t *testing.T) {
	for field, values := range map[string][]string{
		"profile": {"other"}, "driver": {"memory", "postgres"}, "path": {"", " path"}, "namespace": {"", "bad\nname"},
		"capacity": {"0", "849", "-1", "9223372036854775808", "1000.0", "1e3", "01000"}, "caller_capacity": {"0", "1000", "1001"},
		"admitted_rps": {"0", "-1", "+5", " 5", "9223372036854775807"}, "admitted_burst": {"-1", "1001", "00"},
	} {
		for _, value := range values {
			t.Run(field, func(t *testing.T) {
				fields := replayProfile()
				fields[field] = value
				name := writeReplayProfile(t, fields)
				c, err := LoadReplayProfile(t.Context(), name, [32]byte{1})
				if !errors.Is(err, ErrReplayConfig) || c.Path != "" || strings.Contains(err.Error(), name) {
					t.Fatal("invalid profile accepted or unsafe error", err)
				}
			})
		}
	}
	name := writeReplayProfile(t, replayProfile())
	if _, err := LoadReplayProfile(t.Context(), name, [32]byte{}); !errors.Is(err, ErrReplayConfig) {
		t.Fatal("implicit epoch accepted")
	}
	if _, err := LoadReplayProfile(nil, name, [32]byte{1}); !errors.Is(err, ErrReplayConfig) {
		t.Fatal("nil context accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := LoadReplayProfile(ctx, name, [32]byte{1}); !errors.Is(err, context.Canceled) {
		t.Fatal("lost cancellation")
	}
	fields := replayProfile()
	fields["admitted_burst"] = "0"
	name = writeReplayProfile(t, fields)
	if _, err := LoadReplayProfile(t.Context(), name, [32]byte{1}); err != nil {
		t.Fatal("zero burst rejected", err)
	}
}
func TestReplayProfileStrictJSON(t *testing.T) {
	for _, raw := range []string{`null`, `{}`, `{"profile":"a","profile":"b"}`, `{"profile":"a","pr\u006ffile":"b"}`, `{"profile":null}`, `{"capacity":1000}`, `{} {}`, strings.Repeat(" ", 65537)} {
		name := filepath.Join(t.TempDir(), "replay.json")
		writeTransportTestFile(t, name, []byte(raw))
		if _, err := LoadReplayProfile(t.Context(), name, [32]byte{1}); !errors.Is(err, ErrReplayConfig) {
			t.Fatal("invalid JSON accepted")
		}
	}
	fields := replayProfile()
	fields["epoch"] = "not-an-authoritative-epoch"
	if _, err := LoadReplayProfile(t.Context(), writeReplayProfile(t, fields), [32]byte{1}); !errors.Is(err, ErrReplayConfig) {
		t.Fatal("local epoch override accepted")
	}
}

func FuzzReplayProfile(f *testing.F) {
	b, _ := json.Marshal(replayProfile())
	f.Add(b)
	f.Add([]byte(`{"driver":"sqlite","driver":"memory"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		name := filepath.Join(t.TempDir(), "replay.json")
		writeTransportTestFile(t, name, data)
		c, err := LoadReplayProfile(t.Context(), name, [32]byte{1})
		if err != nil {
			if !errors.Is(err, ErrReplayConfig) || c.Path != "" {
				t.Fatal("unsafe partial replay config")
			}
			return
		}
		if !validReplaySettings(c) || !filepath.IsAbs(c.Path) || c.Epoch != [32]byte{1} {
			t.Fatal("invalid accepted profile")
		}
	})
}
