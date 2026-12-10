package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"

	"github.com/pakoanalytics/codefactory/orchestrator/internal/domain"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/repository"
)

// RepositoriesService handles repository operations.
type RepositoriesService struct {
	log   *slog.Logger
	store repository.Store
}

// NewRepositoriesService creates a new service instance.
func NewRepositoriesService(log *slog.Logger, store repository.Store) *RepositoriesService {
	return &RepositoriesService{
		log:   log,
		store: store,
	}
}

// RegisterInput represents repository registration request.
type RegisterInput struct {
	URL            string
	Authorized     bool
	AuthToken      *string
	DefaultBranch  *string
}

// Register registers a new repository.
func (rs *RepositoriesService) Register(ctx context.Context, input RegisterInput) (*domain.Repository, error) {
	// Validate URL format
	parsedURL, err := url.Parse(input.URL)
	if err != nil || parsedURL.Scheme == "" || parsedURL.Host == "" {
		return nil, errors.New("invalid repository URL")
	}

	// Check for duplicate
	existing, _ := rs.store.GetRepositoryByURL(ctx, input.URL)
	if existing != nil {
		return nil, fmt.Errorf("repository %s already registered", input.URL)
	}

	// Extract owner and name from URL (e.g., https://github.com/owner/name)
	// This is a simplified extraction; real implementations should handle various Git hosting patterns
	owner, name := extractOwnerAndName(input.URL)
	if owner == "" || name == "" {
		return nil, errors.New("unable to extract owner and repository name from URL")
	}

	repo := &domain.Repository{
		URL:              input.URL,
		Owner:            owner,
		Name:             name,
		Authorized:       input.Authorized,
		AuthorizationToken: "",
		IsPublic:         true,
		Status:           "registered",
	}

	if input.DefaultBranch != nil && *input.DefaultBranch != "" {
		repo.DefaultBranch = *input.DefaultBranch
	} else {
		repo.DefaultBranch = "main"
	}

	// In production, encrypt the token before storing
	if input.AuthToken != nil && *input.AuthToken != "" && input.Authorized {
		// TODO: Implement encryption
		repo.AuthorizationToken = *input.AuthToken
	}

	id, err := rs.store.RegisterRepository(ctx, repo)
	if err != nil {
		rs.log.Error("failed to register repository", "url", input.URL, "error", err)
		return nil, fmt.Errorf("failed to register repository: %w", err)
	}

	repo.ID = id
	rs.log.Info("repository registered", "id", id, "url", input.URL)

	return repo, nil
}

// GetRepository retrieves a repository by ID.
func (rs *RepositoriesService) GetRepository(ctx context.Context, id int64) (*domain.Repository, error) {
	return rs.store.GetRepository(ctx, id)
}

// GetRepositoryByURL retrieves a repository by URL.
func (rs *RepositoriesService) GetRepositoryByURL(ctx context.Context, url string) (*domain.Repository, error) {
	return rs.store.GetRepositoryByURL(ctx, url)
}

// ListRepositories retrieves all registered repositories.
func (rs *RepositoriesService) ListRepositories(ctx context.Context) ([]*domain.Repository, error) {
	repos, err := rs.store.ListRepositories(ctx, map[string]interface{}{})
	if err != nil {
		rs.log.Error("failed to list repositories", "error", err)
		return nil, err
	}
	return repos, nil
}

// UpdateConfiguration updates repository configuration.
func (rs *RepositoriesService) UpdateConfiguration(ctx context.Context, id int64, defaultBranch *string, status *string) error {
	repo, err := rs.store.GetRepository(ctx, id)
	if err != nil {
		return err
	}

	if defaultBranch != nil && *defaultBranch != "" {
		repo.DefaultBranch = *defaultBranch
	}

	if status != nil && isValidStatus(*status) {
		repo.Status = *status
	}

	if err := rs.store.UpdateRepository(ctx, repo); err != nil {
		rs.log.Error("failed to update repository", "id", id, "error", err)
		return err
	}

	rs.log.Info("repository updated", "id", id)
	return nil
}

// Remove marks a repository as removed.
func (rs *RepositoriesService) Remove(ctx context.Context, id int64) error {
	if err := rs.store.DeleteRepository(ctx, id); err != nil {
		rs.log.Error("failed to remove repository", "id", id, "error", err)
		return err
	}

	rs.log.Info("repository removed", "id", id)
	return nil
}

// extractOwnerAndName parses a Git repository URL to extract owner and name.
func extractOwnerAndName(repoURL string) (owner, name string) {
	// Parse https://github.com/owner/repo.git or https://github.com/owner/repo
	parsedURL, err := url.Parse(repoURL)
	if err != nil {
		return "", ""
	}

	path := parsedURL.Path
	if len(path) > 0 && path[0] == '/' {
		path = path[1:]
	}

	// Remove .git suffix if present
	if len(path) > 4 && path[len(path)-4:] == ".git" {
		path = path[:len(path)-4]
	}

	parts := split(path, '/')
	if len(parts) >= 2 {
		return parts[len(parts)-2], parts[len(parts)-1]
	}

	return "", ""
}

func split(s string, sep byte) []string {
	var parts []string
	var current string
	for i := 0; i < len(s); i++ {
		if s[i] == sep {
			if current != "" {
				parts = append(parts, current)
				current = ""
			}
		} else {
			current += string(s[i])
		}
	}
	if current != "" {
		parts = append(parts, current)
	}
	return parts
}

func isValidStatus(status string) bool {
	validStatuses := map[string]bool{
		"registered": true,
		"active":     true,
		"suspended":  true,
		"removed":    true,
	}
	return validStatuses[status]
}
