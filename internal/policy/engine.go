package policy

import "context"

type Action string

const (
	ActionAllow      Action = "allow"
	ActionL1Deny     Action = "l1_deny"
	ActionL2PauseAsk Action = "l2_pause_ask"
)

type CommandEvalInput struct {
	EngagementID string
	SessionID    string
	SandboxID    string
	Command      string
	WorkDir      string
}

type NetworkEvalInput struct {
	EngagementID string
	SessionID    string
	SandboxID    string
	Method       string
	Host         string
	Port         int
	Path         string
	Query        string
	Headers      map[string]string
	BodyPreview  string // 仅传脱敏后正文前 4KB
}

type Decision struct {
	Action  Action `json:"action"`
	RuleID  string `json:"rule_id"`
	Reason  string `json:"reason"`
	Details string `json:"details,omitempty"`
}

type PolicyEngine interface {
	EvalCommand(ctx context.Context, in CommandEvalInput) Decision
	EvalNetwork(ctx context.Context, in NetworkEvalInput) Decision
}
