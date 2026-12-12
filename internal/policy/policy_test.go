package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pentest-control-env/pce/internal/runtime"
)

func TestCommandAndNetworkBlock(t *testing.T) {
	text := FormatCommandBlock("prod-safe-block-delete", "no delete")
	if !strings.HasPrefix(text, "[PCE_POLICY_BLOCK · NOT_TARGET_DEFENSE]\n") {
		t.Fatalf("text %q", text)
	}
	if strings.Contains(text, "403") {
		t.Fatal("command block mentions 403")
	}
	rec := httptest.NewRecorder()
	WriteNetworkBlock(rec, "prod-safe-block-delete", "HTTP DELETE is blocked/gated by host governance policy")
	if rec.Code != http.StatusUnavailableForLegalReasons {
		t.Fatalf("status %d", rec.Code)
	}
	if rec.Code == http.StatusForbidden {
		t.Fatal("bare 403")
	}
	if rec.Header().Get("X-PCE-Policy-Block") != "true" {
		t.Fatal(rec.Header())
	}
	if !strings.Contains(rec.Body.String(), `"pce_policy_block":true`) || !strings.Contains(rec.Body.String(), `"not_target_defense":true`) {
		t.Fatalf("body %s", rec.Body.String())
	}
}

func TestProfilesDiffer(t *testing.T) {
	type spec struct {
		profile string
		method  string
		path    string
		command string
		action  Action
		rule    string
	}
	cases := []spec{
		{ProfileReconReadonly, "DELETE", "/api/x", "rm -rf /tmp/a", ActionL1Deny, "recon-readonly-deny-unsafe-method"},
		{ProfileProdSafe, "DELETE", "/api/x", "rm -rf /tmp/a", ActionL2PauseAsk, "prod-safe-block-delete"},
		{ProfileStagingActive, "DELETE", "/api/x", "rm -rf /tmp/a", ActionAllow, "default-allow"},
		{ProfileCTFLab, "DELETE", "/api/x", "rm -rf /tmp/a", ActionAllow, "ctf-lab-allow-network"},
	}
	seen := map[string]Action{}
	for _, tc := range cases {
		eng, err := NewEngine(tc.profile, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		net := eng.EvalNetwork(context.Background(), NetworkEvalInput{Method: tc.method, Path: tc.path})
		if net.Action != tc.action || net.RuleID != tc.rule {
			t.Fatalf("%s network %+v", tc.profile, net)
		}
		seen[tc.profile] = net.Action
		cmd := eng.EvalCommand(context.Background(), CommandEvalInput{Command: tc.command, SandboxID: "sb"})
		switch tc.profile {
		case ProfileReconReadonly:
			if cmd.Action != ActionL1Deny {
				t.Fatalf("recon command %+v", cmd)
			}
		case ProfileProdSafe:
			if cmd.Action != ActionL2PauseAsk {
				t.Fatalf("prod command %+v", cmd)
			}
		default:
			if cmd.Action != ActionAllow {
				t.Fatalf("%s command %+v", tc.profile, cmd)
			}
		}
	}
	if seen[ProfileReconReadonly] == seen[ProfileProdSafe] || seen[ProfileProdSafe] == seen[ProfileStagingActive] {
		t.Fatalf("profiles did not differ: %+v", seen)
	}
	staging, err := NewEngine(ProfileStagingActive, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d := staging.EvalNetwork(context.Background(), NetworkEvalInput{Method: "POST", Path: "/admin/factory-reset"}); d.Action != ActionL2PauseAsk {
		t.Fatalf("factory %+v", d)
	}
	if d := staging.EvalCommand(context.Background(), CommandEvalInput{Command: "mkfs.ext4 /dev/vda"}); d.Action != ActionL2PauseAsk {
		t.Fatalf("mkfs %+v", d)
	}
	prod, err := NewEngine(ProfileProdSafe, []Rule{{
		ID: "custom-block", Scope: "network", Methods: []string{"POST"}, PathRegex: `(?i)/api/admin/reset`, Action: ActionL2PauseAsk, Reason: "custom",
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d := prod.EvalNetwork(context.Background(), NetworkEvalInput{Method: "POST", Path: "/api/admin/reset"}); d.RuleID != "custom-block" {
		t.Fatalf("custom %+v", d)
	}
	if _, err := NewEngine("allow", nil, nil); err == nil {
		t.Fatal("expected unknown profile to fail closed")
	}
}

func TestLoopNormalizationDedupes(t *testing.T) {
	a := Normalize("curl https://x/item-550e8400-e29b-41d4-a716-446655440000")
	b := Normalize("curl https://x/item-550e8400-e29b-41d4-a716-446655440099")
	if a != b || !strings.Contains(a, "<uuid>") {
		t.Fatalf("uuid %q %q", a, b)
	}
	c := Normalize("rm /tmp/payload-1712345678")
	d := Normalize("rm /tmp/payload-1712999999")
	if c != d {
		t.Fatalf("numbers %q %q", c, d)
	}
	e := Normalize("GET /v1/2024-05-01T12:30:45Z/x")
	f := Normalize("GET /v1/2020-01-02T01:02:03Z/x")
	if e != f || !strings.Contains(e, "<ts>") {
		t.Fatalf("ts %q %q", e, f)
	}
	eng, err := NewEngine(ProfileCTFLab, nil, NewLoopBreaker(20, 4))
	if err != nil {
		t.Fatal(err)
	}
	var last Decision
	for i := 0; i < 4; i++ {
		last = eng.EvalCommand(context.Background(), CommandEvalInput{
			SandboxID: "sb",
			Command:   "curl https://x/item-550e8400-e29b-41d4-a716-44665544000" + string(rune('0'+i)),
		})
	}
	if last.Action != ActionL1Deny || last.RuleID != "loop-breaker" {
		t.Fatalf("loop %+v", last)
	}
}

func TestHITLOrderTimeoutAndRollback(t *testing.T) {
	t.Run("pause before checkpoint", func(t *testing.T) {
		release := make(chan struct{})
		rt := &gateRT{release: release}
		svc, err := NewService(rt, "reject", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan HITLDecision, 1)
		go func() {
			d, err := svc.Request(context.Background(), Input{SandboxID: "sb", RuleID: "r", Kind: "network", RecentSteps: []string{"1", "2", "3", "4"}})
			if err != nil {
				t.Errorf("request %v", err)
			}
			done <- d
		}()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			rt.mu.Lock()
			phase := rt.phase
			rt.mu.Unlock()
			if phase == "pausing" {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		rt.mu.Lock()
		if rt.phase != "pausing" || rt.checkpointed {
			t.Fatalf("phase %s checkpointed %v", rt.phase, rt.checkpointed)
		}
		rt.mu.Unlock()
		close(release)
		waitPending(t, svc)
		if err := svc.Decide(ApprovalResolution{RequestID: svc.ListPending()[0].ID, Decision: HITLApprove}); err != nil {
			t.Fatal(err)
		}
		if got := <-done; got != HITLApprove {
			t.Fatalf("decision %s", got)
		}
		if !rt.resumed || rt.checkpointBeforePause {
			t.Fatalf("rt %+v", rt)
		}
	})

	t.Run("timeout fails closed", func(t *testing.T) {
		rt := &recordRT{}
		svc, err := NewService(rt, "reject", 30*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		d, err := svc.Request(context.Background(), Input{SandboxID: "sb", RuleID: "r"})
		if err != nil {
			t.Fatal(err)
		}
		if d != HITLReject {
			t.Fatalf("decision %s", d)
		}
		if !rt.resumed || rt.rolled || rt.destroyed {
			t.Fatalf("timeout actions resumed=%v rolled=%v destroyed=%v", rt.resumed, rt.rolled, rt.destroyed)
		}
	})

	t.Run("reject rollback", func(t *testing.T) {
		rt := &recordRT{}
		svc, err := NewService(rt, "reject", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		ready := make(chan ApprovalRequest, 1)
		svc.Notifiers = []HITLNotifier{notifyFunc(func(ctx context.Context, req ApprovalRequest) error {
			if len(req.RecentSteps) != 3 || req.RecentSteps[0] != "b" {
				t.Errorf("steps %#v", req.RecentSteps)
			}
			ready <- req
			return nil
		})}
		svc.Scrub = func(s string) string { return strings.ReplaceAll(s, "SECRET", "{{CRED}}") }
		done := make(chan HITLDecision, 1)
		go func() {
			d, err := svc.Request(context.Background(), Input{
				SandboxID: "sb", RuleID: "r", Summary: "token SECRET",
				RecentSteps: []string{"a", "b", "c SECRET", "d"},
			})
			if err != nil {
				t.Errorf("request %v", err)
			}
			done <- d
		}()
		req := <-ready
		if strings.Contains(req.Summary, "SECRET") || strings.Contains(strings.Join(req.RecentSteps, " "), "SECRET") {
			t.Fatalf("secret leaked %#v", req)
		}
		if err := svc.Decide(ApprovalResolution{RequestID: req.ID, Decision: HITLRejectRollback, Operator: "op"}); err != nil {
			t.Fatal(err)
		}
		if got := <-done; got != HITLRejectRollback {
			t.Fatalf("decision %s", got)
		}
		if !rt.rolled || rt.snap == "" {
			t.Fatalf("rollback snap %q rolled %v", rt.snap, rt.rolled)
		}
	})

	t.Run("notify error fails closed", func(t *testing.T) {
		rt := &recordRT{}
		svc, err := NewService(rt, "abort", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		svc.Notifiers = []HITLNotifier{notifyFunc(func(ctx context.Context, req ApprovalRequest) error {
			return io.ErrClosedPipe
		})}
		d, err := svc.Request(context.Background(), Input{SandboxID: "sb", RuleID: "r"})
		if err == nil || d != HITLAbort || !rt.destroyed {
			t.Fatalf("d %s err %v destroyed %v", d, err, rt.destroyed)
		}
	})

	t.Run("on_timeout allow rejected", func(t *testing.T) {
		if _, err := NewService(&recordRT{}, "allow", time.Second); err == nil {
			t.Fatal("expected allow to be rejected")
		}
	})
}

func TestHITLConcurrentPauseOrder(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rt := &recordRT{}
			svc, err := NewService(rt, "reject", 20*time.Millisecond)
			if err != nil {
				t.Errorf("svc %v", err)
				return
			}
			d, err := svc.Request(context.Background(), Input{SandboxID: "sb", RuleID: "r"})
			if err != nil || d != HITLReject {
				t.Errorf("d %s err %v", d, err)
			}
			if len(rt.order) < 2 || rt.order[0] != "pause" || rt.order[1] != "checkpoint" {
				t.Errorf("order %v", rt.order)
			}
		}(i)
	}
	wg.Wait()
}

func TestHITLAPIAndWebhook(t *testing.T) {
	rt := &recordRT{}
	svc, err := NewService(rt, "reject", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer hook.Close()
	svc.Notifiers = []HITLNotifier{WebhookNotifier{URL: hook.URL, Client: hook.Client()}}
	api := httptest.NewServer(svc.Handler())
	defer api.Close()
	done := make(chan HITLDecision, 1)
	go func() {
		d, err := svc.Request(context.Background(), Input{SandboxID: "sb", RuleID: "prod-safe-block-delete", Kind: "network"})
		if err != nil {
			t.Errorf("request %v", err)
		}
		done <- d
	}()
	waitPending(t, svc)
	resp, err := http.Get(api.URL + "/api/v1/hitl/pending")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "prod-safe-block-delete") {
		t.Fatalf("pending %s", body)
	}
	id := svc.ListPending()[0].ID
	post, err := http.Post(api.URL+"/api/v1/hitl/"+id+"/decide", "application/json", strings.NewReader(`{"decision":"abort","operator":"op"}`))
	if err != nil {
		t.Fatal(err)
	}
	post.Body.Close()
	if post.StatusCode != http.StatusOK {
		t.Fatalf("decide %d", post.StatusCode)
	}
	if got := <-done; got != HITLAbort || !rt.destroyed {
		t.Fatalf("got %s destroyed %v", got, rt.destroyed)
	}
	bad, err := http.Post(api.URL+"/api/v1/hitl/"+id+"/decide", "application/json", strings.NewReader(`{"decision":"allow"}`))
	if err != nil {
		t.Fatal(err)
	}
	bad.Body.Close()
	if bad.StatusCode == http.StatusOK {
		t.Fatal("allow was accepted")
	}
}

type notifyFunc func(context.Context, ApprovalRequest) error

func (f notifyFunc) Notify(ctx context.Context, req ApprovalRequest) error { return f(ctx, req) }

type recordRT struct {
	mu        sync.Mutex
	order     []string
	resumed   bool
	rolled    bool
	destroyed bool
	snap      string
}

func (r *recordRT) Pause(ctx context.Context, id runtime.SandboxID) error {
	r.add("pause")
	return nil
}
func (r *recordRT) Checkpoint(ctx context.Context, id runtime.SandboxID, label string) (runtime.SnapshotID, error) {
	r.add("checkpoint")
	r.mu.Lock()
	r.snap = "snap-1"
	r.mu.Unlock()
	return "snap-1", nil
}
func (r *recordRT) Resume(ctx context.Context, id runtime.SandboxID) error {
	r.add("resume")
	r.mu.Lock()
	r.resumed = true
	r.mu.Unlock()
	return nil
}
func (r *recordRT) Rollback(ctx context.Context, id runtime.SandboxID, snap runtime.SnapshotID) error {
	r.add("rollback")
	r.mu.Lock()
	r.rolled = true
	r.mu.Unlock()
	return nil
}
func (r *recordRT) Destroy(ctx context.Context, id runtime.SandboxID) error {
	r.add("destroy")
	r.mu.Lock()
	r.destroyed = true
	r.mu.Unlock()
	return nil
}
func (r *recordRT) add(s string) {
	r.mu.Lock()
	r.order = append(r.order, s)
	r.mu.Unlock()
}

type gateRT struct {
	mu                    sync.Mutex
	phase                 string
	checkpointed          bool
	checkpointBeforePause bool
	resumed               bool
	release               chan struct{}
}

func (g *gateRT) Pause(ctx context.Context, id runtime.SandboxID) error {
	g.mu.Lock()
	g.phase = "pausing"
	g.mu.Unlock()
	<-g.release
	g.mu.Lock()
	g.phase = "paused"
	g.mu.Unlock()
	return nil
}
func (g *gateRT) Checkpoint(ctx context.Context, id runtime.SandboxID, label string) (runtime.SnapshotID, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.phase != "paused" {
		g.checkpointBeforePause = true
	}
	g.checkpointed = true
	return "snap", nil
}
func (g *gateRT) Resume(ctx context.Context, id runtime.SandboxID) error {
	g.mu.Lock()
	g.resumed = true
	g.mu.Unlock()
	return nil
}
func (g *gateRT) Rollback(ctx context.Context, id runtime.SandboxID, snap runtime.SnapshotID) error {
	return nil
}
func (g *gateRT) Destroy(ctx context.Context, id runtime.SandboxID) error { return nil }

func TestCommandChainsAndSQL(t *testing.T) {
	recon, err := NewEngine(ProfileReconReadonly, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{
		"echo ok; rm -rf /tmp/x",
		"echo ok && rm -rf /tmp/x",
		"echo ok || halt",
		"echo ok | rm -rf /tmp/x",
		`sh -c "rm -rf /tmp/x"`,
		"DROP TABLE users",
		"drop database app",
		"TRUNCATE sessions",
		"FLUSHALL",
	} {
		if d := recon.EvalCommand(context.Background(), CommandEvalInput{Command: cmd, SandboxID: "sb"}); d.Action != ActionL1Deny {
			t.Fatalf("%s %+v", cmd, d)
		}
	}
	if d := recon.EvalCommand(context.Background(), CommandEvalInput{Command: "echo rm", SandboxID: "sb"}); d.Action == ActionL1Deny {
		t.Fatalf("echo rm %+v", d)
	}
	staging, err := NewEngine(ProfileStagingActive, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d := staging.EvalCommand(context.Background(), CommandEvalInput{Command: "echo ok && dd if=/dev/zero of=/dev/sda", SandboxID: "sb"}); d.Action != ActionL2PauseAsk {
		t.Fatalf("chain dd %+v", d)
	}
	if d := staging.EvalCommand(context.Background(), CommandEvalInput{Command: "rm -rf /tmp", SandboxID: "sb"}); d.Action == ActionL2PauseAsk {
		t.Fatalf("staging rm %+v", d)
	}
}

func TestLoopKeepsPortsAndVariedSuccess(t *testing.T) {
	got := Normalize("curl http://10.1.2.3:8080/page/12 id=42")
	if strings.Contains(got, "<n>") || !strings.Contains(got, "8080") || !strings.Contains(got, "/page/12") || !strings.Contains(got, "id=42") {
		t.Fatalf("normalize %q", got)
	}
	b := NewLoopBreaker(20, 4)
	for i := 0; i < 6; i++ {
		if b.Record("sb", "id") {
			t.Fatal("varied success tripped the breaker")
		}
		b.Observe("sb", "id", fmt.Sprintf("uid=%d", i), true)
	}
	same := NewLoopBreaker(20, 4)
	tripped := false
	for i := 0; i < 4; i++ {
		tripped = same.Record("sb", "id")
		same.Observe("sb", "id", "uid=0", true)
	}
	if !tripped {
		t.Fatal("identical success output should still trip")
	}
}

type payloadNote struct {
	payload any
}

func (n *payloadNote) Notify(ctx context.Context, req ApprovalRequest) error {
	n.payload = req.Payload
	return nil
}

func TestHITLScrubsPayloadAndKeepsFeedback(t *testing.T) {
	release := make(chan struct{})
	close(release)
	svc, err := NewService(&gateRT{release: release}, "reject", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	svc.Scrub = func(s string) string { return strings.ReplaceAll(s, "SECRET", "{{CRED}}") }
	note := &payloadNote{}
	svc.Notifiers = []HITLNotifier{note}
	done := make(chan error, 1)
	go func() {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			pending := svc.ListPending()
			if len(pending) > 0 {
				done <- svc.Decide(ApprovalResolution{RequestID: pending[0].ID, Decision: HITLReject, Feedback: "stop now"})
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		done <- errNoDecision
	}()
	_, err = svc.Request(context.Background(), Input{
		SandboxID: "sb", RuleID: "r",
		Payload: map[string]any{"cmd": "SECRET", "nested": map[string]any{"v": "SECRET"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(note.payload)
	if strings.Contains(string(raw), "SECRET") || !strings.Contains(string(raw), "{{CRED}}") {
		t.Fatalf("payload %s", raw)
	}
	if svc.Feedback("sb") != "stop now" {
		t.Fatalf("feedback %q", svc.Feedback("sb"))
	}
}

var errNoDecision = errString("no decision")

type errString string

func (e errString) Error() string { return string(e) }

func waitPending(t *testing.T, svc *Service) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(svc.ListPending()) > 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("pending request did not appear")
}
