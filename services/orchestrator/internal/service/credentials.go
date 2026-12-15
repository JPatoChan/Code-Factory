package service

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/pakoanalytics/codefactory/orchestrator/internal/crypto"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/repository"
)

// MigrateCredentials re-encrypts any legacy plaintext repository credentials
// using the configured key. Plaintext credentials are never used at runtime,
// so starting without a key while plaintext credentials exist is refused
// rather than silently dropping or exposing them.
func MigrateCredentials(ctx context.Context, log *slog.Logger, store repository.Store, c *crypto.Cipher) error {
	repos, err := store.ListRepositories(ctx, nil)
	if err != nil {
		return fmt.Errorf("credential migration: list repositories: %w", err)
	}
	var plaintext, migrated int
	for _, repo := range repos {
		if repo.AuthorizationToken == "" || crypto.IsEncrypted(repo.AuthorizationToken) {
			continue
		}
		if c == nil {
			plaintext++
			continue
		}
		sealed, err := c.Encrypt(repo.AuthorizationToken)
		if err != nil {
			return fmt.Errorf("credential migration: repository %d: %w", repo.ID, err)
		}
		repo.AuthorizationToken = sealed
		if err := store.UpdateRepository(ctx, repo); err != nil {
			return fmt.Errorf("credential migration: repository %d: %w", repo.ID, err)
		}
		migrated++
	}
	if migrated > 0 {
		log.InfoContext(ctx, "repository credentials encrypted at rest", "migrated", migrated)
	}
	if plaintext > 0 {
		return fmt.Errorf("%d repository credential(s) are stored in plaintext; set CREDENTIAL_ENCRYPTION_KEY so they can be encrypted at startup", plaintext)
	}
	return nil
}
