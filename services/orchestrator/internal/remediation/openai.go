package remediation

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// OpenAI talks to any OpenAI-compatible chat completions endpoint. The API
// key is sent only as a bearer header and never logged.
type OpenAI struct {
	BaseURL string
	APIKey  string
	ModelID string
	Client  *http.Client
}

func (o *OpenAI) Name() string  { return "openai" }
func (o *OpenAI) Model() string { return o.ModelID }

const systemPrompt = `You are a security remediation assistant. Fix exactly the reported finding.
Rules:
- Only modify the files provided; return the COMPLETE new content for each changed file.
- Never add credentials, tokens, or secret values. Replace secrets with environment variable lookups.
- Lines marked <REDACTED_SECRET> hide a real secret; keep the identifier, replace the value source.
- Keep changes minimal and behavior-preserving.
Respond with JSON only: {"title": string, "explanation": string, "files": [{"path": string, "content": string}]}.
If the finding cannot be fixed safely by editing these files, respond: {"unsupported": true, "explanation": string}.`

type chatRequest struct {
	Model    string        `json:"model"`
	Messages []chatMessage `json:"messages"`
	Temp     float64       `json:"temperature"`
}
type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}
type chatResponse struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

type llmOutput struct {
	Unsupported bool   `json:"unsupported"`
	Title       string `json:"title"`
	Explanation string `json:"explanation"`
	Files       []struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	} `json:"files"`
}

// BuildPrompt renders the user message for a request. Exported for tests.
func BuildPrompt(req Request) string {
	var sb strings.Builder
	f := req.Finding
	fmt.Fprintf(&sb, "Finding #%d (%s, %s severity, category %s)\nRule: %s %s\nLocation: %s:%d-%d\nDescription: %s\nGuidance: %s\n\n",
		f.ID, f.Scanner, f.Severity, f.Category, f.RuleID, f.RuleName, f.FilePath, f.StartLine, f.EndLine, f.Description, f.Advice)
	for _, file := range req.Files {
		fmt.Fprintf(&sb, "=== FILE: %s ===\n%s\n=== END FILE ===\n", file.Path, file.Content)
	}
	return sb.String()
}

func (o *OpenAI) Propose(ctx context.Context, req Request) (*Response, error) {
	client := o.Client
	if client == nil {
		client = &http.Client{Timeout: 90 * time.Second}
	}
	body, _ := json.Marshal(chatRequest{
		Model: o.ModelID,
		Messages: []chatMessage{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: BuildPrompt(req)},
		},
	})
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(o.BaseURL, "/")+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if o.APIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+o.APIKey)
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("llm request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4*MaxFileBytes))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("llm provider returned HTTP %d", resp.StatusCode)
	}
	var cr chatResponse
	if err := json.Unmarshal(raw, &cr); err != nil || len(cr.Choices) == 0 {
		return nil, fmt.Errorf("llm provider returned an unreadable response")
	}
	content := strings.TrimSpace(cr.Choices[0].Message.Content)
	content = strings.TrimPrefix(content, "```json")
	content = strings.TrimPrefix(content, "```")
	content = strings.TrimSuffix(content, "```")

	var out llmOutput
	if err := json.Unmarshal([]byte(strings.TrimSpace(content)), &out); err != nil {
		return nil, fmt.Errorf("llm output was not valid JSON")
	}
	if out.Unsupported {
		return nil, fmt.Errorf("%w: %s", ErrUnsupported, out.Explanation)
	}
	res := &Response{Title: out.Title, Explanation: out.Explanation}
	for _, f := range out.Files {
		res.Files = append(res.Files, File{Path: f.Path, Content: f.Content})
	}
	return res, nil
}
