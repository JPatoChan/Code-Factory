// Package config loads orchestrator settings from environment variables.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"
)

type Config struct {
	Addr           string
	LogLevel       slog.Level
	DatabaseURL    string
	RedisURL       string
	RemediationURL string
	ProbeTimeout   time.Duration
	APIKey         string // never logged or exposed
}

// Load reads configuration from the process environment.
func Load() (Config, error) { return load(os.Getenv) }

func load(get func(string) string) (Config, error) {
	c := Config{
		Addr:           or(get("ORCHESTRATOR_ADDR"), ":8080"),
		DatabaseURL:    get("DATABASE_URL"),
		RedisURL:       get("REDIS_URL"),
		RemediationURL: or(get("REMEDIATION_URL"), "http://localhost:8000"),
		ProbeTimeout:   2 * time.Second,
		APIKey:         get("ORCHESTRATOR_API_KEY"),
	}
	if err := c.LogLevel.UnmarshalText([]byte(or(strings.ToUpper(get("LOG_LEVEL")), "INFO"))); err != nil {
		return c, fmt.Errorf("invalid LOG_LEVEL: %w", err)
	}
	var errs []error
	if c.DatabaseURL == "" {
		errs = append(errs, errors.New("DATABASE_URL is required"))
	}
	if c.RedisURL == "" {
		errs = append(errs, errors.New("REDIS_URL is required"))
	}
	return c, errors.Join(errs...)
}

func or(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
