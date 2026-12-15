package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/pakoanalytics/codefactory/orchestrator/internal/api"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/config"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/crypto"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/migrations"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/platform"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/remediation"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/repository"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/service"
)

func main() {
	if err := run(); err != nil {
		slog.Error("orchestrator exited", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pg, err := platform.NewPostgres(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pg.Close()

	// Run migrations
	if err := migrations.Run(log, cfg.DatabaseURL); err != nil {
		return err
	}

	// Create repository store for API
	store := repository.NewPostgresStore(pg.Pool)

	cipher, err := crypto.New(cfg.CredentialKey)
	if err != nil {
		return fmt.Errorf("CREDENTIAL_ENCRYPTION_KEY: %w", err)
	}
	if err := service.MigrateCredentials(ctx, log, store, cipher); err != nil {
		return err
	}

	var provider remediation.Provider = remediation.Mock{}
	if cfg.RemediationProvider == "openai" {
		provider = &remediation.OpenAI{BaseURL: cfg.RemediationLLMURL, APIKey: cfg.RemediationLLMKey, ModelID: cfg.RemediationLLMModel}
	}
	log.Info("remediation provider configured", "provider", provider.Name(), "model", provider.Model())

	// Backfill heuristic risk scores for findings persisted before scoring
	// existed (idempotent; recomputes only rows whose score changed).
	if err := service.BackfillRiskScores(ctx, log, store); err != nil {
		return err
	}
	if err := service.BackfillFindingGroups(ctx, log, store); err != nil {
		return err
	}

	rd, err := platform.NewRedis(cfg.RedisURL)
	if err != nil {
		return err
	}
	defer rd.Close()
	remediationSvc := &platform.HTTPService{
		ServiceName: "remediation",
		URL:         cfg.RemediationURL + "/health/ready",
		Client:      &http.Client{Timeout: cfg.ProbeTimeout},
	}

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           api.New(log, []platform.Checker{pg, rd}, []platform.Checker{remediationSvc}, cfg.ProbeTimeout, store, cfg.APIKey, api.Options{Cipher: cipher, Provider: provider, GitHubAPIURL: cfg.GitHubAPIURL, ValidationTestTimeout: cfg.ValidationTestTimeout}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	errc := make(chan error, 1)
	go func() {
		log.Info("orchestrator listening", "addr", cfg.Addr)
		errc <- srv.ListenAndServe()
	}()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
