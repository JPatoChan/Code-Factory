// Package platform wraps connectivity to PostgreSQL, Redis and peer services.
package platform

import (
	"context"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

// Checker reports whether a dependency is reachable.
type Checker interface {
	Name() string
	Check(ctx context.Context) error
}

type Postgres struct{ Pool *pgxpool.Pool }

func NewPostgres(ctx context.Context, url string) (*Postgres, error) {
	// pgxpool connects lazily, so startup does not depend on database availability.
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	return &Postgres{Pool: pool}, nil
}

func (p *Postgres) Name() string                    { return "postgres" }
func (p *Postgres) Check(ctx context.Context) error { return p.Pool.Ping(ctx) }
func (p *Postgres) Close()                          { p.Pool.Close() }

type Redis struct{ Client *redis.Client }

func NewRedis(url string) (*Redis, error) {
	opts, err := redis.ParseURL(url)
	if err != nil {
		return nil, err
	}
	return &Redis{Client: redis.NewClient(opts)}, nil
}

func (r *Redis) Name() string                    { return "redis" }
func (r *Redis) Check(ctx context.Context) error { return r.Client.Ping(ctx).Err() }
func (r *Redis) Close() error                    { return r.Client.Close() }

// HTTPService probes a peer service's readiness endpoint.
type HTTPService struct {
	ServiceName string
	URL         string
	Client      *http.Client
}

func (h *HTTPService) Name() string { return h.ServiceName }
func (h *HTTPService) Check(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.URL, nil)
	if err != nil {
		return err
	}
	resp, err := h.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}
