package policy

import (
	"context"
	"time"
)

type HITLDecision string

const (
	HITLApprove        HITLDecision = "approve"
	HITLReject         HITLDecision = "reject"
	HITLRejectRollback HITLDecision = "reject_rollback"
	HITLAbort          HITLDecision = "abort"
)

type ApprovalRequest struct {
	ID           string    `json:"id"`
	EngagementID string    `json:"engagement_id"`
	SandboxID    string    `json:"sandbox_id"`
	SnapshotID   string    `json:"snapshot_id"`
	Kind         string    `json:"kind"` // "command" | "network"
	RuleID       string    `json:"rule_id"`
	Reason       string    `json:"reason"`
	Summary      string    `json:"summary"`
	Payload      any       `json:"payload"`
	RecentSteps  []string  `json:"recent_steps"` // 最近 3 步脱敏轨迹
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type ApprovalResolution struct {
	RequestID string       `json:"request_id"`
	Decision  HITLDecision `json:"decision"`
	Feedback  string       `json:"feedback,omitempty"`
	Operator  string       `json:"operator,omitempty"`
	DecidedAt time.Time    `json:"decided_at"`
}

type HITLNotifier interface {
	Notify(ctx context.Context, req ApprovalRequest) error
}
