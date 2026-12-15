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

	// CredentialKey is the AES-256 key (hex or base64) used to encrypt
	// repository credentials at rest. Never logged or exposed.
	CredentialKey string

	// Remediation provider settings. "mock" is deterministic and offline.
	RemediationProvider string // mock | openai
	RemediationLLMURL   string // OpenAI-compatible base URL
	RemediationLLMKey   string // never logged or exposed
	RemediationLLMModel string

	ValidationTestTimeout time.Duration // isolated test run limit
	GitHubAPIURL          string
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

		CredentialKey:       get("CREDENTIAL_ENCRYPTION_KEY"),
		RemediationProvider: or(strings.ToLower(get("REMEDIATION_PROVIDER")), "mock"),
		RemediationLLMURL:   get("REMEDIATION_LLM_URL"),
		RemediationLLMKey:   get("REMEDIATION_LLM_API_KEY"),
		RemediationLLMModel: or(get("REMEDIATION_LLM_MODEL"), "gpt-4o-mini"),
		GitHubAPIURL:        or(get("GITHUB_API_URL"), "https://api.github.com"),
	}
	if d, err := time.ParseDuration(or(get("VALIDATION_TEST_TIMEOUT"), "10m")); err == nil && d > 0 {
		c.ValidationTestTimeout = d
	} else {
		c.ValidationTestTimeout = 10 * time.Minute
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
	switch c.RemediationProvider {
	case "mock":
	case "openai":
		if c.RemediationLLMURL == "" {
			errs = append(errs, errors.New("REMEDIATION_LLM_URL is required when REMEDIATION_PROVIDER=openai"))
		}
	default:
		errs = append(errs, fmt.Errorf("unsupported REMEDIATION_PROVIDER %q", c.RemediationProvider))
	}
	return c, errors.Join(errs...)
}

func or(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
