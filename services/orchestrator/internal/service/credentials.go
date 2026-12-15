package service

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/pakoanalytics/codefactory/orchestrator/internal/crypto"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/repository"
)

// MigrateCredentials re-encrypts any legacy plaintext repository credentials
// using the configured key. Without a key it only reports how many remain in
// plaintext; credentials are never dropped.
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
		log.WarnContext(ctx, "repository credentials stored in plaintext; set CREDENTIAL_ENCRYPTION_KEY to encrypt them", "count", plaintext)
	}
	return nil
}
