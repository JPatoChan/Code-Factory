package service

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/pakoanalytics/codefactory/orchestrator/internal/crypto"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/domain"
)

func TestCloneTokenRequiresAuthorization(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "env-token")
	if got, _ := cloneToken(&domain.Repository{Authorized: false, AuthorizationToken: "repo-token"}, nil); got != "" {
		t.Fatalf("unauthorized repository must not receive credentials, got %q", got)
	}
	// Legacy plaintext remains usable without a key.
	if got, err := cloneToken(&domain.Repository{Authorized: true, AuthorizationToken: "repo-token"}, nil); got != "repo-token" || err != nil {
		t.Fatalf("repository token should take precedence, got %q (%v)", got, err)
	}
	if got, _ := cloneToken(&domain.Repository{Authorized: true}, nil); got != "env-token" {
		t.Fatalf("expected GITHUB_TOKEN fallback, got %q", got)
	}
	c, _ := crypto.New(base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))
	sealed, _ := c.Encrypt("enc-token")
	if got, err := cloneToken(&domain.Repository{Authorized: true, AuthorizationToken: sealed}, c); got != "enc-token" || err != nil {
		t.Fatalf("encrypted token not decrypted: %q %v", got, err)
	}
	if _, err := cloneToken(&domain.Repository{Authorized: true, AuthorizationToken: sealed}, nil); err == nil {
		t.Fatal("encrypted token without key must fail, not fall back")
	}
}

func TestGitAuthEnvNeverExposesRawToken(t *testing.T) {
	t.Setenv("GIT_CONFIG_COUNT", "2")
	env := gitAuthEnv("https://github.com/acme/private.git", "ghp_secret")
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "ghp_secret") {
		t.Fatal("raw token leaked into git environment")
	}
	if !strings.Contains(joined, "GIT_CONFIG_KEY_2=http.https://github.com/.extraheader") || !strings.Contains(joined, "GIT_CONFIG_COUNT=3") {
		t.Fatal("extraheader must be host-scoped and appended after existing GIT_CONFIG entries")
	}
	if !strings.Contains(joined, "GIT_TERMINAL_PROMPT=0") {
		t.Fatal("git must not block on interactive prompts")
	}
	// Non-HTTPS targets never receive credentials.
	if plain := strings.Join(gitAuthEnv("git@github.com:acme/private.git", "ghp_secret"), "\n"); strings.Contains(plain, ".extraheader") {
		t.Fatal("credentials attached to non-https URL")
	}
}
