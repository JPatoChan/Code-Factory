package remediation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// TestResult is the outcome of running repository tests in isolation.
type TestResult struct {
	Status  string // skipped, passed, failed, timeout, error
	Command string
	Output  string // bounded, never includes environment or credentials
}

// TestPlan is the ecosystem-specific command and image for a repository.
type TestPlan struct {
	Image   string
	Command string
}

// DetectTestPlan picks a conventional test command for the repository, or
// returns false when none is recognized.
func DetectTestPlan(root string) (TestPlan, bool) {
	exists := func(name string) bool { _, err := os.Stat(filepath.Join(root, name)); return err == nil }
	switch {
	case exists("go.mod"):
		return TestPlan{Image: "golang:1.23-alpine", Command: "go test ./..."}, true
	case exists("package.json"):
		b, _ := os.ReadFile(filepath.Join(root, "package.json"))
		if bytes.Contains(b, []byte(`"test"`)) {
			return TestPlan{Image: "node:20-alpine", Command: "npm test --silent"}, true
		}
	case exists("pytest.ini") || exists("pyproject.toml") || exists("tests") || exists("test"):
		return TestPlan{Image: "python:3.12-alpine", Command: "python -m pytest -q -x"}, true
	}
	return TestPlan{}, false
}

// SandboxOptions bound the isolated test execution.
type SandboxOptions struct {
	Timeout       time.Duration
	Memory        string // e.g. "1g"
	CPUs          string // e.g. "1"
	PIDsLimit     int
	ImageOverride string
}

const maxTestOutput = 16 * 1024

// RunTestsIsolated executes the repository's tests inside a disposable,
// unprivileged container with no network, dropped capabilities, resource
// limits, a scrubbed environment, and a hard timeout. The workspace is
// mounted at /workspace; nothing else from the host is visible.
func RunTestsIsolated(ctx context.Context, root string, opts SandboxOptions) TestResult {
	plan, ok := DetectTestPlan(root)
	if !ok {
		return TestResult{Status: "skipped", Output: "no recognized test command"}
	}
	if opts.ImageOverride != "" {
		plan.Image = opts.ImageOverride
	}
	if _, err := exec.LookPath("docker"); err != nil {
		return TestResult{Status: "skipped", Command: plan.Command, Output: "isolated runtime (docker) unavailable; tests not executed outside a sandbox"}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Minute
	}
	if opts.Memory == "" {
		opts.Memory = "1g"
	}
	if opts.CPUs == "" {
		opts.CPUs = "1"
	}
	if opts.PIDsLimit <= 0 {
		opts.PIDsLimit = 256
	}

	runCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	absRoot, _ := filepath.Abs(root)
	args := []string{
		"run", "--rm",
		"--network", "none",
		"--user", "65534:65534",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--memory", opts.Memory, "--cpus", opts.CPUs, "--pids-limit", fmt.Sprint(opts.PIDsLimit),
		"--read-only", "--tmpfs", "/tmp:rw,size=256m",
		"--env", "HOME=/tmp", "--env", "CI=true", "--env", "GOFLAGS=-mod=mod", "--env", "GOCACHE=/tmp/gocache", "--env", "GOPATH=/tmp/go", "--env", "npm_config_cache=/tmp/npm",
		"-v", absRoot + ":/workspace:rw",
		"-w", "/workspace",
		plan.Image, "sh", "-c", plan.Command,
	}
	cmd := exec.CommandContext(runCtx, "docker", args...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "DOCKER_HOST=" + os.Getenv("DOCKER_HOST")}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	output := out.String()
	if len(output) > maxTestOutput {
		output = output[len(output)-maxTestOutput:]
	}
	res := TestResult{Command: plan.Command, Output: output}
	switch {
	case err == nil:
		res.Status = "passed"
	case errors.Is(runCtx.Err(), context.DeadlineExceeded):
		res.Status = "timeout"
	default:
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() > 0 && exitErr.ExitCode() < 125 {
			res.Status = "failed"
		} else {
			res.Status = "error"
			res.Output = strings.TrimSpace(output + "\n" + err.Error())
		}
	}
	return res
}
