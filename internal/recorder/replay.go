package recorder

// TrafficRecord is referenced by ReplayResult.
// CONTRACTS.md names the type and does not define its fields.
type TrafficRecord struct{}

// AssertionCheck is referenced by ReplayResult.
// CONTRACTS.md names the type and does not define its fields.
type AssertionCheck struct{}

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
