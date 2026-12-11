package policy

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

type allowEngine struct{}

func (allowEngine) EvalCommand(ctx context.Context, in CommandEvalInput) Decision {
	return Decision{Action: ActionAllow, RuleID: "ok", Reason: in.Command}
}

func (allowEngine) EvalNetwork(ctx context.Context, in NetworkEvalInput) Decision {
	return Decision{Action: ActionL1Deny, RuleID: "net", Reason: in.Method, Details: in.Path}
}

type nopNotifier struct{}

func (nopNotifier) Notify(ctx context.Context, req ApprovalRequest) error { return nil }

func TestPolicyContract(t *testing.T) {
	if ActionAllow != "allow" || ActionL1Deny != "l1_deny" || ActionL2PauseAsk != "l2_pause_ask" {
		t.Fatal("action constants drifted")
	}
	var engine PolicyEngine = allowEngine{}
	cmd := engine.EvalCommand(context.Background(), CommandEvalInput{Command: "id", WorkDir: "/workspace"})
	if cmd.Action != ActionAllow || cmd.Reason != "id" {
		t.Fatalf("%+v", cmd)
	}
	net := engine.EvalNetwork(context.Background(), NetworkEvalInput{Method: "DELETE", Path: "/api"})
	raw, err := json.Marshal(net)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(raw) || net.RuleID != "net" || net.Details != "/api" {
		t.Fatalf("%s", raw)
	}
	var note HITLNotifier = nopNotifier{}
	req := ApprovalRequest{
		ID: "a1", EngagementID: "eng", SandboxID: "sb", SnapshotID: "snap",
		Kind: "network", RuleID: "prod-safe-block-delete", Reason: "delete",
		Summary: "DELETE /api", Payload: map[string]string{"method": "DELETE"},
		RecentSteps: []string{"one", "two", "three"},
		CreatedAt:   time.Unix(10, 0).UTC(), ExpiresAt: time.Unix(20, 0).UTC(),
	}
	if err := note.Notify(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var back ApprovalRequest
	if err := json.Unmarshal(encoded, &back); err != nil {
		t.Fatal(err)
	}
	if back.ID != "a1" || back.Kind != "network" || len(back.RecentSteps) != 3 || back.SnapshotID != "snap" {
		t.Fatalf("%+v", back)
	}
	res := ApprovalResolution{RequestID: "a1", Decision: HITLRejectRollback, Operator: "op", DecidedAt: time.Unix(30, 0).UTC()}
	if res.Decision != "reject_rollback" || HITLApprove != "approve" || HITLReject != "reject" || HITLAbort != "abort" {
		t.Fatal(res.Decision)
	}
}
