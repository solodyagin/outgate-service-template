// Package config validates application mode and deployment startup settings.
package config

import "errors"

type Mode string

const (
	Local        Mode = "local"
	Development  Mode = "development"
	Production   Mode = "production"
	LocalAddress      = "127.0.0.1:8080"
)

type Config struct {
	Mode Mode
}

// Load reads only application configuration. Missing mode means production,
// which is not implemented yet; it must never enable a local HTTP listener.
func Load(getenv func(string) string) (Config, error) {
	c := Config{Mode: Mode(getenv("SERVICE_MODE"))}
	if c.Mode == "" {
		c.Mode = Production
	}
	return c, c.Validate()
}

func (c Config) Validate() error {
	switch c.Mode {
	case Local:
		return nil
	case "", Production:
		return errors.New("production mode is not implemented; explicitly set SERVICE_MODE=local for local development")
	case Development:
		return errors.New("development tunnel mode is not implemented; explicitly set SERVICE_MODE=local for local development")
	default:
		return errors.New("invalid SERVICE_MODE: expected local, development or production")
	}
}
