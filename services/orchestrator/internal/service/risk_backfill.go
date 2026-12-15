package service

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/pakoanalytics/codefactory/orchestrator/internal/repository"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/risk"
)

// BackfillRiskScores recomputes heuristic risk scores for all persisted
// findings using the same scoring logic applied at ingestion. It is
// deterministic and idempotent, so it is safe to run on every startup.
func BackfillRiskScores(ctx context.Context, log *slog.Logger, store repository.Store) error {
	repos, err := store.ListRepositories(ctx, nil)
	if err != nil {
		return fmt.Errorf("risk backfill: list repositories: %w", err)
	}

	var updated int
	for _, repo := range repos {
		findings, err := store.ListFindings(ctx, repo.ID)
		if err != nil {
			return fmt.Errorf("risk backfill: list findings for repo %d: %w", repo.ID, err)
		}
		for _, f := range findings {
			ruleID := ""
			if f.RuleID != nil {
				ruleID = *f.RuleID
			}
			score := risk.Score(f.Severity, f.Category, ruleID, f.CVSSScore)
			if score == f.RiskScore {
				continue
			}
			f.RiskScore = score
			if err := store.UpdateFinding(ctx, f); err != nil {
				return fmt.Errorf("risk backfill: update finding %d: %w", f.ID, err)
			}
			updated++
		}
	}

	if updated > 0 {
		log.InfoContext(ctx, "risk scores backfilled", "updated", updated)
	}
	return nil
}
