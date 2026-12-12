package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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

// CLINotifier prints an approval card. It does not grant the request.
type CLINotifier struct {
	Out io.Writer
}

func (n CLINotifier) Notify(ctx context.Context, req ApprovalRequest) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if n.Out == nil {
		return nil
	}
	_, err := fmt.Fprintf(n.Out, "HITL %s sandbox=%s rule=%s\n%s\n", req.ID, req.SandboxID, req.RuleID, req.Summary)
	return err
}

// WebhookNotifier POSTs the approval card. A non-2xx response fails closed.
type WebhookNotifier struct {
	URL    string
	Client *http.Client
}

func (n WebhookNotifier) Notify(ctx context.Context, req ApprovalRequest) error {
	if n.URL == "" {
		return nil
	}
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, n.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	client := n.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook status %d", resp.StatusCode)
	}
	return nil
}
