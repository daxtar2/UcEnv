package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pentest-control-env/pce/internal/config"
	"github.com/pentest-control-env/pce/internal/network"
	"github.com/pentest-control-env/pce/internal/policy"
	"github.com/pentest-control-env/pce/internal/runtime"
	"github.com/pentest-control-env/pce/internal/runtime/mock"
)

func testHost(t *testing.T) *Host {
	t.Helper()
	engine, err := policy.NewEngine(policy.ProfileCTFLab, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHost(mock.New())
	h.Engine = engine
	h.EngagementID = "unit"
	h.Scrub = func(s string) string { return strings.ReplaceAll(s, "SECRET", "{{CRED_USER_A}}") }
	t.Cleanup(h.Close)
	return h
}

func callTool(t *testing.T, h *Host, name string, args any) (map[string]any, bool) {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	result, err := h.CallTool(context.Background(), name, raw)
	if err != nil {
		t.Fatal(err)
	}
	body, ok := result.(map[string]any)
	if !ok {
		t.Fatalf("result %T", result)
	}
	isErr, _ := body["isError"].(bool)
	sc, ok := body["structuredContent"].(json.RawMessage)
	if !ok {
		t.Fatalf("structured %T", body["structuredContent"])
	}
	var out map[string]any
	if err := json.Unmarshal(sc, &out); err != nil {
		t.Fatal(err)
	}
	return out, isErr
}

func TestToolsListAndStdio(t *testing.T) {
	h := testHost(t)
	srv := &Server{Host: h}
	var out bytes.Buffer
	msg := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	in := fmt.Sprintf("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\nContent-Length: %d\r\n\r\n%s", len(msg), msg)
	if err := srv.ServeStdio(context.Background(), strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, protocolVersion) {
		t.Fatalf("initialize: %s", text)
	}
	if !strings.HasPrefix(text, "{") || !strings.Contains(text, "Content-Length:") {
		t.Fatalf("framing: %s", text)
	}
	var listed struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	parts := strings.Split(text, "Content-Length:")
	body := parts[len(parts)-1]
	idx := strings.Index(body, "{")
	if err := json.Unmarshal([]byte(body[idx:]), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Result.Tools) != 9 {
		t.Fatalf("tools %d", len(listed.Result.Tools))
	}
}

func TestStreamableHTTP(t *testing.T) {
	h := testHost(t)
	ts := httptest.NewServer(&Server{Host: h})
	defer ts.Close()
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !bytes.HasPrefix(body, []byte("event: message\ndata: ")) {
		t.Fatalf("sse %d %s", resp.StatusCode, body)
	}
}

func TestSessionIsolationAndPTY(t *testing.T) {
	h := testHost(t)
	if _, isErr := callTool(t, h, "sandbox_write_file", map[string]any{"session_id": "a", "path": "/workspace/only-a", "content": "SECRET"}); isErr {
		t.Fatal("write")
	}
	missing, isErr := callTool(t, h, "sandbox_read_file", map[string]any{"session_id": "b", "path": "/workspace/only-a"})
	if !isErr {
		t.Fatalf("session b saw session a: %+v", missing)
	}
	got, isErr := callTool(t, h, "sandbox_read_file", map[string]any{"session_id": "a", "path": "/workspace/only-a"})
	if isErr || got["content"] != "{{CRED_USER_A}}" {
		t.Fatalf("scrub %+v err %v", got, isErr)
	}
	listed, isErr := callTool(t, h, "sandbox_list_dir", map[string]any{"session_id": "a", "path": "/workspace"})
	if isErr {
		t.Fatal(listed)
	}
	execed, isErr := callTool(t, h, "sandbox_exec", map[string]any{"session_id": "a", "command": "echo hello"})
	if isErr || execed["stdout"] != "hello\n" {
		t.Fatalf("exec %+v", execed)
	}
	opened, isErr := callTool(t, h, "sandbox_pty_open", map[string]any{"session_id": "a", "rows": 24, "cols": 80})
	if isErr {
		t.Fatal(opened)
	}
	ptyID, _ := opened["pty_id"].(string)
	wrote, isErr := callTool(t, h, "sandbox_pty_write", map[string]any{"session_id": "a", "pty_id": ptyID, "input": "echo pty-ok\n", "wait_ms": 1000})
	if isErr || !strings.Contains(fmt.Sprint(wrote["output"]), "pty-ok") {
		t.Fatalf("pty %+v", wrote)
	}
	if _, isErr := callTool(t, h, "sandbox_pty_write", map[string]any{"session_id": "b", "pty_id": ptyID, "input": "echo no\n"}); !isErr {
		t.Fatal("pty crossed sessions")
	}
	closed, isErr := callTool(t, h, "sandbox_pty_close", map[string]any{"session_id": "a", "pty_id": ptyID})
	if isErr || closed["ok"] != true {
		t.Fatalf("close %+v", closed)
	}
}

func TestParallelSessions(t *testing.T) {
	h := testHost(t)
	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	for _, sid := range []string{"p1", "p2"} {
		sid := sid
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, isErr := callTool(t, h, "sandbox_write_file", map[string]any{"session_id": sid, "path": "/workspace/" + sid, "content": sid})
			if isErr {
				errCh <- fmt.Errorf("%s write", sid)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestAssembleExec(t *testing.T) {
	dir := t.TempDir()
	eng, err := config.Parse([]byte(fmt.Sprintf(`apiVersion: pce.io/v1alpha1
kind: Engagement
metadata:
  name: unit
spec:
  profile: ctf-lab
  runtime:
    provider: mock
  network:
    proxy_listen: "127.0.0.1:18888"
    target_allow:
      - "example.com:443"
  recorder:
    output_dir: %q
`, dir)))
	if err != nil {
		t.Fatal(err)
	}
	h, err := Assemble(eng, mock.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	out, isErr := callTool(t, h, "sandbox_exec", map[string]any{"command": "echo assembled"})
	if isErr || out["stdout"] != "assembled\n" {
		t.Fatalf("%+v", out)
	}
	if h.LogPath == "" {
		t.Fatal("missing log")
	}
	if h.Proxy == nil || h.Proxy.CA == nil || len(h.Spec.CACertPEM) == 0 {
		t.Fatal("assemble did not attach a CA")
	}
}

func TestAssembleWebhook(t *testing.T) {
	dir := t.TempDir()
	eng, err := config.Parse([]byte(fmt.Sprintf(`apiVersion: pce.io/v1alpha1
kind: Engagement
metadata:
  name: unit
spec:
  profile: ctf-lab
  runtime:
    provider: mock
  network:
    proxy_listen: "127.0.0.1:18888"
    target_allow:
      - "example.com:443"
  hitl:
    webhook_url: "http://127.0.0.1:9/hook"
  recorder:
    output_dir: %q
`, dir)))
	if err != nil {
		t.Fatal(err)
	}
	h, err := Assemble(eng, mock.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	if len(h.HITL.Notifiers) != 1 {
		t.Fatalf("notifiers %d", len(h.HITL.Notifiers))
	}
}

type captureExec struct {
	*mock.Provider
	cmd  string
	args []string
}

func (c *captureExec) Exec(ctx context.Context, id runtime.SandboxID, req runtime.ExecReq) (*runtime.ExecResult, error) {
	c.cmd = req.Command
	c.args = append([]string(nil), req.Args...)
	return c.Provider.Exec(ctx, id, req)
}

func TestExecUsesShell(t *testing.T) {
	rt := &captureExec{Provider: mock.New()}
	engine, err := policy.NewEngine(policy.ProfileCTFLab, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHost(rt)
	h.Engine = engine
	t.Cleanup(h.Close)
	out, isErr := callTool(t, h, "sandbox_exec", map[string]any{"command": `echo "hello world"`})
	if isErr || out["stdout"] != "hello world\n" {
		t.Fatalf("%+v", out)
	}
	if rt.cmd != "/bin/sh" || len(rt.args) != 2 || rt.args[0] != "-c" || rt.args[1] != `echo "hello world"` {
		t.Fatalf("exec %s %v", rt.cmd, rt.args)
	}
}

type orderEnforcer struct {
	setup int
}

func (e *orderEnforcer) Setup(ctx context.Context, cfg network.SandboxNetConfig) (*runtime.NetDeviceSpec, error) {
	e.setup++
	return &runtime.NetDeviceSpec{TapName: "tap-test", NetNS: "pce-test", GuestIP: "172.16.0.2/30"}, nil
}

func (e *orderEnforcer) Teardown(ctx context.Context, sandboxID string) error {
	e.setup--
	return nil
}

type orderRT struct {
	*mock.Provider
	saw *runtime.NetDeviceSpec
}

func (o *orderRT) Create(ctx context.Context, spec runtime.SandboxSpec) (runtime.SandboxID, error) {
	if spec.NetDevice != nil {
		cp := *spec.NetDevice
		o.saw = &cp
	}
	return o.Provider.Create(ctx, spec)
}

func TestEnforcerSetupBeforeCreate(t *testing.T) {
	rt := &orderRT{Provider: mock.New()}
	enf := &orderEnforcer{}
	h := NewHost(rt)
	h.Engine, _ = policy.NewEngine(policy.ProfileCTFLab, nil, nil)
	h.Enforcer = enf
	t.Cleanup(h.Close)
	if _, isErr := callTool(t, h, "sandbox_exec", map[string]any{"command": "echo hi"}); isErr {
		t.Fatal("exec")
	}
	if enf.setup != 1 || rt.saw == nil || rt.saw.TapName != "tap-test" {
		t.Fatalf("setup %d device %+v", enf.setup, rt.saw)
	}
}

func TestBindDefaultSandboxEntersHITL(t *testing.T) {
	rt := mock.New()
	engine, err := policy.NewEngine(policy.ProfileProdSafe, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	hitl, err := policy.NewService(rt, "reject", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHost(rt)
	h.Engine = engine
	h.HITL = hitl
	t.Cleanup(h.Close)
	id, err := rt.Create(context.Background(), runtime.SandboxSpec{})
	if err != nil {
		t.Fatal(err)
	}
	var hits int
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer up.Close()
	_, port, _ := net.SplitHostPort(up.Listener.Addr().String())
	proxy := &network.Proxy{Target: &network.SafeDialer{
		TargetAllow: []string{"target.test"}, Channel: "target", AllowLoopbackForTesting: true,
		Lookup: func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		},
	}}
	h.WireProxy(proxy)
	req, _ := http.NewRequest(http.MethodDelete, "http://target.test:"+port+"/item", nil)
	rr := httptest.NewRecorder()
	proxy.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnavailableForLegalReasons || hits != 0 {
		t.Fatalf("unbound default %d hits %d", rr.Code, hits)
	}
	h.BindDefaultSandbox(id)
	go func() {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			pending := hitl.ListPending()
			if len(pending) > 0 {
				_ = hitl.Decide(policy.ApprovalResolution{RequestID: pending[0].ID, Decision: policy.HITLApprove})
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	rr = httptest.NewRecorder()
	proxy.ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent || hits != 1 {
		t.Fatalf("bound default %d hits %d body %s", rr.Code, hits, rr.Body.String())
	}
}

func TestRejectFeedbackInBlockMessage(t *testing.T) {
	rt := mock.New()
	engine, err := policy.NewEngine(policy.ProfileProdSafe, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	hitl, err := policy.NewService(rt, "reject", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHost(rt)
	h.Engine = engine
	h.HITL = hitl
	t.Cleanup(h.Close)
	go func() {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			pending := hitl.ListPending()
			if len(pending) > 0 {
				_ = hitl.Decide(policy.ApprovalResolution{RequestID: pending[0].ID, Decision: policy.HITLReject, Feedback: "use a read-only check"})
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	out, isErr := callTool(t, h, "sandbox_exec", map[string]any{"command": "rm -rf /tmp/a"})
	if isErr || out["policy_blocked"] != true || !strings.Contains(fmt.Sprint(out["block_message"]), "use a read-only check") {
		t.Fatalf("%+v", out)
	}
}

func TestNetworkL2HITL(t *testing.T) {
	rt := mock.New()
	engine, err := policy.NewEngine(policy.ProfileProdSafe, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	hitl, err := policy.NewService(rt, "reject", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHost(rt)
	h.Engine = engine
	h.HITL = hitl
	t.Cleanup(h.Close)
	if _, isErr := callTool(t, h, "sandbox_exec", map[string]any{"session_id": "w", "command": "echo hi"}); isErr {
		t.Fatal("bootstrap")
	}
	var hits int
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer up.Close()
	_, port, _ := net.SplitHostPort(up.Listener.Addr().String())
	proxy := &network.Proxy{Target: &network.SafeDialer{
		TargetAllow: []string{"target.test"}, Channel: "target", AllowLoopbackForTesting: true,
		Lookup: func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		},
	}}
	h.WireProxy(proxy)
	go func() {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			pending := hitl.ListPending()
			if len(pending) > 0 {
				_ = hitl.Decide(policy.ApprovalResolution{RequestID: pending[0].ID, Decision: policy.HITLApprove})
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	req, _ := http.NewRequest(http.MethodDelete, "http://target.test:"+port+"/item", nil)
	req.Header.Set("X-PCE-Session", "w")
	rr := httptest.NewRecorder()
	proxy.ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent || hits != 1 {
		t.Fatalf("approved delete %d hits %d body %s", rr.Code, hits, rr.Body.String())
	}
	req2, _ := http.NewRequest(http.MethodDelete, "http://target.test:"+port+"/item", nil)
	req2.Header.Set("X-PCE-Session", "missing")
	rr2 := httptest.NewRecorder()
	proxy.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusUnavailableForLegalReasons || hits != 1 {
		t.Fatalf("missing sandbox %d hits %d", rr2.Code, hits)
	}
}
