package config

import "testing"

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestLoadDefaults(t *testing.T) {
	c, err := load(env(map[string]string{"DATABASE_URL": "postgres://x", "REDIS_URL": "redis://y"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":8080" || c.RemediationURL == "" {
		t.Fatalf("unexpected defaults: %+v", c)
	}
}

func TestLoadRequiresConnections(t *testing.T) {
	if _, err := load(env(nil)); err == nil {
		t.Fatal("expected error for missing DATABASE_URL and REDIS_URL")
	}
}

func TestLoadBadLogLevel(t *testing.T) {
	_, err := load(env(map[string]string{"DATABASE_URL": "a", "REDIS_URL": "b", "LOG_LEVEL": "loud"}))
	if err == nil {
		t.Fatal("expected error for bad log level")
	}
}
