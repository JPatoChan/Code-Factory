package service

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"

	"github.com/pakoanalytics/codefactory/orchestrator/internal/dedup"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/domain"
	"github.com/pakoanalytics/codefactory/orchestrator/internal/repository"
)

// GroupFindings deterministically recomputes deduplication groups for one
// repository from all of its persisted findings. Original findings, scan
// history, and detection sources are preserved; findings are only linked to
// their group. The operation is idempotent.
func GroupFindings(ctx context.Context, store repository.Store, repositoryID int64) error {
	findings, err := store.ListFindings(ctx, repositoryID)
	if err != nil {
		return fmt.Errorf("grouping: list findings: %w", err)
	}

	byFP := make(map[string][]*domain.Finding)
	for _, f := range findings {
		ruleID := ""
		if f.RuleID != nil {
			ruleID = *f.RuleID
		}
		fp := dedup.Fingerprint(repositoryID, f.Category, ruleID, f.RuleName, f.FilePath, f.Scanner, f.ExternalID, f.StartLine)
		byFP[fp] = append(byFP[fp], f)
	}

	for fp, members := range byFP {
		// Representative = highest risk member; scanners = distinct sources.
		rep := members[0]
		scanners := map[string]bool{}
		first, last := members[0].CreatedAt, members[0].UpdatedAt
		for _, m := range members {
			scanners[m.Scanner] = true
			if m.RiskScore > rep.RiskScore {
				rep = m
			}
			if m.CreatedAt.Before(first) {
				first = m.CreatedAt
			}
			if m.UpdatedAt.After(last) {
				last = m.UpdatedAt
			}
		}
		sources := make([]string, 0, len(scanners))
		for s := range scanners {
			sources = append(sources, s)
		}
		sort.Strings(sources)

		group := &domain.FindingGroup{
			RepositoryID:    repositoryID,
			Fingerprint:     fp,
			Scanner:         strings.Join(sources, ","),
			Category:        rep.Category,
			RuleID:          rep.RuleID,
			RuleName:        rep.RuleName,
			FilePath:        dedup.NormalizePath(rep.FilePath),
			StartLine:       rep.StartLine,
			Severity:        rep.Severity,
			RiskScore:       rep.RiskScore,
			FirstSeenAt:     first,
			LastSeenAt:      last,
			OccurrenceCount: len(members),
			Status:          groupStatus(members),
		}

		groupID, err := store.UpsertFindingGroup(ctx, group)
		if err != nil {
			return fmt.Errorf("grouping: upsert group: %w", err)
		}

		ids := make([]int64, len(members))
		for i, m := range members {
			ids[i] = m.ID
		}
		if err := store.AssignFindingGroup(ctx, groupID, ids); err != nil {
			return fmt.Errorf("grouping: assign members: %w", err)
		}
	}

	return nil
}

func groupStatus(members []*domain.Finding) string {
	open, remediated, ignored := 0, 0, 0
	for _, m := range members {
		switch m.Status {
		case "remediated":
			remediated++
		case "ignored", "suppressed", "false_positive":
			ignored++
		default:
			open++
		}
	}
	switch {
	case open > 0 && remediated == 0 && ignored == 0:
		return "open"
	case open == 0 && remediated > 0 && ignored == 0:
		return "all_remediated"
	case open == 0 && remediated == 0 && ignored > 0:
		return "all_ignored"
	case open > 0:
		return "open"
	default:
		return "mixed"
	}
}

// BackfillFindingGroups recomputes groups for every repository at startup.
// Deterministic and idempotent.
func BackfillFindingGroups(ctx context.Context, log *slog.Logger, store repository.Store) error {
	repos, err := store.ListRepositories(ctx, nil)
	if err != nil {
		return fmt.Errorf("group backfill: list repositories: %w", err)
	}
	for _, repo := range repos {
		if err := GroupFindings(ctx, store, repo.ID); err != nil {
			return err
		}
	}
	log.InfoContext(ctx, "finding groups backfilled", "repositories", len(repos))
	return nil
}
