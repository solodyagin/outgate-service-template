package config

import "testing"

func TestLoadRequiresExplicitLocal(t *testing.T) {
	for _, value := range []string{"", "local", "development", "production", "LOCAL", " local", "other"} {
		t.Run(value, func(t *testing.T) {
			cfg, err := Load(func(key string) string {
				if key != "SERVICE_MODE" {
					t.Fatalf("unexpected configuration lookup: %s", key)
				}
				return value
			})
			if value == "local" {
				if err != nil || cfg.Mode != Local {
					t.Fatalf("local: %+v, %v", cfg, err)
				}
			} else if err == nil {
				t.Fatal("nonlocal mode accepted")
			}
			if value == "" && cfg.Mode != Production {
				t.Fatal("missing mode did not default to production")
			}
		})
	}
}
