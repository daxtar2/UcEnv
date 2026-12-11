package recorder

import "time"

type EventKind string

const (
	EventCommand        EventKind = "command_exec"
	EventHTTP           EventKind = "http_exchange"
	EventPolicyBlock    EventKind = "policy_block"
	EventCredExfilBlock EventKind = "cred_exfil_block"
	EventHITL           EventKind = "hitl_decision"
	EventHealthTrip     EventKind = "health_circuit_trip"
	EventLoopBreak      EventKind = "loop_breaker_trip"
	EventSnapshot       EventKind = "snapshot_op"
)

type RecordEvent struct {
	Seq          int64     `json:"seq"`
	Timestamp    time.Time `json:"ts"`
	EngagementID string    `json:"engagement_id"`
	SessionID    string    `json:"session_id"`
	SandboxID    string    `json:"sandbox_id"`
	StepID       string    `json:"step_id,omitempty"`
	Kind         EventKind `json:"kind"`
	Data         any       `json:"data"` // 写入前必须经过 Scrubber 脱敏！
	PrevHash     string    `json:"prev_hash"`
	EntryHash    string    `json:"entry_hash"` // sha256(prev_hash + "|" + canonical_payload)
}
