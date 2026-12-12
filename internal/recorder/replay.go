package recorder

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pentest-control-env/pce/internal/runtime"
)

// CloneRuntime is the slice of RuntimeProvider Clean-Replay needs.
type CloneRuntime interface {
	Clone(ctx context.Context, snap runtime.SnapshotID, spec runtime.SandboxSpec) (runtime.SandboxID, error)
	Exec(ctx context.Context, id runtime.SandboxID, req runtime.ExecReq) (*runtime.ExecResult, error)
	Destroy(ctx context.Context, id runtime.SandboxID) error
}

// RunReplay clones a clean snapshot, runs the PoC, diffs baseline vs attack, and destroys the clone.
func RunReplay(ctx context.Context, rt CloneRuntime, spec ReplaySpec, scrub Scrubber) (*ReplayResult, error) {
	if rt == nil {
		return nil, fmt.Errorf("replay: runtime is nil")
	}
	start := time.Now()
	id, err := rt.Clone(ctx, runtime.SnapshotID(spec.SnapshotID), runtime.SandboxSpec{
		EngagementID: spec.EngagementID,
		SessionID:    "replay",
	})
	if err != nil {
		return nil, err
	}
	defer rt.Destroy(context.Background(), id)
	clean := func(s string) string {
		if scrub == nil {
			return s
		}
		return scrub.Scrub(s)
	}
	result := &ReplayResult{ReplayID: newReplayID(), AttackTraffic: []TrafficRecord{}}
	timeout := time.Duration(spec.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	switch spec.Kind {
	case "", "script":
		interpreter := spec.Interpreter
		if interpreter == "" {
			interpreter = "bash"
		}
		execCtx, cancel := context.WithTimeout(ctx, timeout)
		res, execErr := rt.Exec(execCtx, id, runtime.ExecReq{Command: interpreter, Args: []string{"-c", spec.Script}, Timeout: timeout})
		cancel()
		if execErr != nil {
			result.Stderr = clean(execErr.Error())
			result.ExitCode = 1
		} else if res != nil {
			result.ExitCode = res.ExitCode
			result.Stdout = clean(res.Stdout)
			result.Stderr = clean(res.Stderr)
		}
	case "http_sequence":
		client := &http.Client{Timeout: timeout}
		if spec.Baseline != nil {
			rec, err := doHTTP(client, *spec.Baseline, clean)
			if err != nil {
				result.Stderr = clean(err.Error())
				result.ExitCode = 1
			} else {
				result.BaselineTraffic = &rec
			}
		}
		for i, req := range spec.Requests {
			rec, err := doHTTP(client, req, clean)
			if err != nil {
				result.Stderr = clean(err.Error())
				result.ExitCode = 1
				break
			}
			rec.ID = fmt.Sprintf("attack-%d", i+1)
			result.AttackTraffic = append(result.AttackTraffic, rec)
		}
	default:
		return nil, fmt.Errorf("replay: unknown kind %q", spec.Kind)
	}
	result.DiffSummary = diffSummary(result)
	result.AssertionResults = evalAssertions(spec.Assertions, result)
	result.Verified = true
	for _, check := range result.AssertionResults {
		if !check.Passed {
			result.Verified = false
			break
		}
	}
	if len(spec.Assertions) == 0 && result.ExitCode != 0 {
		result.Verified = false
	}
	result.DurationMs = time.Since(start).Milliseconds()
	return result, nil
}

func doHTTP(client *http.Client, req ReplayHTTPReq, clean func(string) string) (TrafficRecord, error) {
	httpReq, err := http.NewRequest(req.Method, req.URL, strings.NewReader(req.Body))
	if err != nil {
		return TrafficRecord{}, err
	}
	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return TrafficRecord{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return TrafficRecord{}, err
	}
	return TrafficRecord{
		Method:   req.Method,
		URL:      clean(req.URL),
		Status:   resp.StatusCode,
		ReqBody:  clean(req.Body),
		RespBody: clean(string(body)),
	}, nil
}

func diffSummary(res *ReplayResult) string {
	if res.BaselineTraffic == nil && len(res.AttackTraffic) == 0 {
		return fmt.Sprintf("exit_code=%d", res.ExitCode)
	}
	var b strings.Builder
	if res.BaselineTraffic != nil {
		fmt.Fprintf(&b, "baseline status=%d bytes=%d\n", res.BaselineTraffic.Status, len(res.BaselineTraffic.RespBody))
	}
	statusChanged := false
	bodyChanged := false
	for i, atk := range res.AttackTraffic {
		fmt.Fprintf(&b, "attack[%d] status=%d bytes=%d\n", i, atk.Status, len(atk.RespBody))
		if res.BaselineTraffic != nil {
			if atk.Status != res.BaselineTraffic.Status {
				statusChanged = true
			}
			if atk.RespBody != res.BaselineTraffic.RespBody {
				bodyChanged = true
			}
		}
	}
	fmt.Fprintf(&b, "status_changed=%t\nbody_changed=%t\n", statusChanged, bodyChanged)
	return b.String()
}

func evalAssertions(assertions []ReplayAssertion, res *ReplayResult) []AssertionCheck {
	out := make([]AssertionCheck, 0, len(assertions))
	for _, a := range assertions {
		check := AssertionCheck{Type: a.Type, Expected: a.Expected}
		switch a.Type {
		case "exit_code":
			check.Actual = strconv.Itoa(res.ExitCode)
			check.Passed = check.Actual == a.Expected
		case "status_code":
			status := 0
			if n := len(res.AttackTraffic); n > 0 {
				status = res.AttackTraffic[n-1].Status
			} else if res.BaselineTraffic != nil {
				status = res.BaselineTraffic.Status
			}
			check.Actual = strconv.Itoa(status)
			check.Passed = check.Actual == a.Expected
		case "body_contains":
			body := res.Stdout
			for _, atk := range res.AttackTraffic {
				body += atk.RespBody
			}
			check.Actual = body
			check.Passed = strings.Contains(body, a.Expected)
		case "body_regex":
			body := res.Stdout
			for _, atk := range res.AttackTraffic {
				body += atk.RespBody
			}
			re, err := regexp.Compile(a.Expected)
			check.Passed = err == nil && re.MatchString(body)
			check.Actual = body
		case "diff_from_baseline":
			check.Actual = res.DiffSummary
			switch a.Expected {
			case "status":
				check.Passed = strings.Contains(res.DiffSummary, "status_changed=true")
			case "body":
				check.Passed = strings.Contains(res.DiffSummary, "body_changed=true")
			default:
				check.Passed = strings.Contains(res.DiffSummary, "status_changed=true") || strings.Contains(res.DiffSummary, "body_changed=true")
			}
		default:
			check.Passed = false
			check.Actual = "unknown assertion"
		}
		out = append(out, check)
	}
	return out
}

func newReplayID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "replay-" + hex.EncodeToString(b[:])
}

// TrafficRecord is one scrubbed host-side exchange.
// CONTRACTS.md names the type without fields; these are the ground-truth columns Phase 4 records.
type TrafficRecord struct {
	ID       string `json:"id"`
	Method   string `json:"method"`
	URL      string `json:"url"`
	Status   int    `json:"status"`
	ReqBody  string `json:"req_body,omitempty"`
	RespBody string `json:"resp_body,omitempty"`
}

// AssertionCheck is one replay assertion outcome.
type AssertionCheck struct {
	Type     string `json:"type"`
	Expected string `json:"expected"`
	Actual   string `json:"actual,omitempty"`
	Passed   bool   `json:"passed"`
}

type ReplaySpec struct {
	EngagementID string            `json:"engagement_id"`
	SnapshotID   string            `json:"snapshot_id"`
	Kind         string            `json:"kind"` // "script" | "http_sequence"
	Script       string            `json:"script,omitempty"`
	Interpreter  string            `json:"interpreter,omitempty"` // "bash" | "python3"
	Baseline     *ReplayHTTPReq    `json:"baseline,omitempty"`
	Requests     []ReplayHTTPReq   `json:"requests,omitempty"`
	Assertions   []ReplayAssertion `json:"assertions,omitempty"`
	TimeoutSec   int               `json:"timeout_sec,omitempty"`
}

type ReplayHTTPReq struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

type ReplayAssertion struct {
	Type     string `json:"type"` // "exit_code" | "status_code" | "body_contains" | "body_regex" | "diff_from_baseline"
	Expected string `json:"expected"`
}

type ReplayResult struct {
	ReplayID         string           `json:"replay_id"`
	Verified         bool             `json:"verified"`
	ExitCode         int              `json:"exit_code"`
	Stdout           string           `json:"stdout"`
	Stderr           string           `json:"stderr"`
	BaselineTraffic  *TrafficRecord   `json:"baseline_traffic,omitempty"`
	AttackTraffic    []TrafficRecord  `json:"attack_traffic"`
	DiffSummary      string           `json:"diff_summary,omitempty"`
	AssertionResults []AssertionCheck `json:"assertion_results"`
	DurationMs       int64            `json:"duration_ms"`
}
