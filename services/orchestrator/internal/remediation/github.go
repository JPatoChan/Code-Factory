package remediation

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// PullRequest is the subset of provider PR metadata we persist.
type PullRequest struct {
	Number int
	URL    string
}

// PullRequestInput describes a PR to open. Base is always the repository's
// default branch; Head must be a dedicated remediation branch.
type PullRequestInput struct {
	Owner, Repo string
	Title, Body string
	Head, Base  string
}

// GitHubClient abstracts the PR provider so tests never reach the network.
type GitHubClient interface {
	FindOpenPullRequest(ctx context.Context, token, owner, repo, headBranch string) (*PullRequest, error)
	CreatePullRequest(ctx context.Context, token string, in PullRequestInput) (*PullRequest, error)
}

// GitHubREST talks to the GitHub REST API. Tokens are sent only as a bearer
// header on the request and are never logged or placed in URLs.
type GitHubREST struct {
	BaseURL string
	Client  *http.Client
}

func (g *GitHubREST) client() *http.Client {
	if g.Client != nil {
		return g.Client
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (g *GitHubREST) base() string {
	if g.BaseURL == "" {
		return "https://api.github.com"
	}
	return strings.TrimRight(g.BaseURL, "/")
}

func (g *GitHubREST) do(ctx context.Context, token, method, path string, body any, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, g.base()+path, rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.client().Do(req)
	if err != nil {
		return 0, fmt.Errorf("github request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		var ge struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &ge)
		return resp.StatusCode, fmt.Errorf("github API returned HTTP %d: %s", resp.StatusCode, ge.Message)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("github response unreadable")
		}
	}
	return resp.StatusCode, nil
}

type ghPR struct {
	Number  int    `json:"number"`
	HTMLURL string `json:"html_url"`
}

func (g *GitHubREST) FindOpenPullRequest(ctx context.Context, token, owner, repo, headBranch string) (*PullRequest, error) {
	q := url.Values{"state": {"open"}, "head": {owner + ":" + headBranch}, "per_page": {"1"}}
	var prs []ghPR
	if _, err := g.do(ctx, token, http.MethodGet, fmt.Sprintf("/repos/%s/%s/pulls?%s", url.PathEscape(owner), url.PathEscape(repo), q.Encode()), nil, &prs); err != nil {
		return nil, err
	}
	if len(prs) == 0 {
		return nil, nil
	}
	return &PullRequest{Number: prs[0].Number, URL: prs[0].HTMLURL}, nil
}

func (g *GitHubREST) CreatePullRequest(ctx context.Context, token string, in PullRequestInput) (*PullRequest, error) {
	payload := map[string]any{
		"title":                 in.Title,
		"body":                  in.Body,
		"head":                  in.Head,
		"base":                  in.Base,
		"maintainer_can_modify": true,
		"draft":                 false,
	}
	var pr ghPR
	if _, err := g.do(ctx, token, http.MethodPost, fmt.Sprintf("/repos/%s/%s/pulls", url.PathEscape(in.Owner), url.PathEscape(in.Repo)), payload, &pr); err != nil {
		return nil, err
	}
	return &PullRequest{Number: pr.Number, URL: pr.HTMLURL}, nil
}
