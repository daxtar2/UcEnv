package e2e

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pentest-control-env/pce/internal/adapter/mcp"
	"github.com/pentest-control-env/pce/internal/adapter/wrapper"
	"github.com/pentest-control-env/pce/internal/network"
	"github.com/pentest-control-env/pce/internal/policy"
	"github.com/pentest-control-env/pce/internal/recorder"
	"github.com/pentest-control-env/pce/internal/runtime"
	"github.com/pentest-control-env/pce/internal/runtime/mock"
)

const (
	llmSecret  = "llm-secret-value"
	userSecret = "user-token-value"
)

func TestModeAControlLoop(t *testing.T) {
	t.Setenv("PCE_E2E_LLM", llmSecret)
	t.Setenv("PCE_E2E_USER", userSecret)

	var deletes, fails atomic.Int32
	var mu sync.Mutex
	authSeen := ""
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodDelete:
			deletes.Add(1)
			_, _ = io.WriteString(w, "deleted")
		case r.URL.Path == "/fail":
			fails.Add(1)
			http.Error(w, "boom", http.StatusInternalServerError)
		case r.URL.Path == "/auth":
			mu.Lock()
			authSeen = r.Header.Get("Authorization")
			mu.Unlock()
			_, _ = io.WriteString(w, r.Header.Get("Authorization"))
		case r.URL.Path == "/ok":
			_, _ = io.WriteString(w, "ok")
		default:
			_, _ = io.WriteString(w, "readonly")
		}
	}))
	defer target.Close()
	internalHits := atomic.Int32{}
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		internalHits.Add(1)
		_, _ = io.WriteString(w, "sensitive-internal")
	}))
	defer internal.Close()
	otherHits := atomic.Int32{}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		_, _ = io.WriteString(w, "should-not-see")
	}))
	defer other.Close()

	creds, err := network.NewStaticPlaceholderProvider([]network.Credential{
		{Placeholder: "{{CRED_LLM_ANTHROPIC}}", Source: "env:PCE_E2E_LLM", BindHosts: []string{"llm.test"}, Channel: "management"},
		{Placeholder: "{{CRED_USER_A}}", Source: "env:PCE_E2E_USER", BindHosts: []string{"target.test"}, BindPathPrefixes: []string{"/auth"}, Channel: "target"},
	})
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	targetDial := &network.SafeDialer{
		TargetAllow: []string{"target.test", "other.test"}, Channel: "target",
		AllowLoopbackForTesting: true, Lookup: lookup,
	}
	mgmtDial := &network.SafeDialer{
		LLMAllow: []string{"llm.test"}, Channel: "management",
		AllowLoopbackForTesting: true, Lookup: lookup,
	}
	rt := &countRT{Provider: mock.New()}
	engine, err := policy.NewEngine(policy.ProfileProdSafe, nil, policy.NewLoopBreaker(20, 4))
	if err != nil {
		t.Fatal(err)
	}
	hitl, err := policy.NewService(rt, string(policy.HITLReject), 8*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	hitl.Scrub = creds.Scrub
	logPath := filepath.Join(t.TempDir(), "events.jsonl")
	log, err := recorder.Open(logPath, creds)
	if err != nil {
		t.Fatal(err)
	}
	host := mcp.NewHost(rt)
	host.EngagementID = "e2e"
	host.Engine = engine
	host.HITL = hitl
	host.Log = log
	host.LogPath = logPath
	host.Scrub = creds.Scrub
	t.Cleanup(host.Close)
	proxy := &network.Proxy{
		Target: targetDial, Management: mgmtDial, Creds: creds,
		Health: &network.Health{Limits: network.HealthLimits{
			MaxQPS: 100, MaxBandwidth: 1 << 20, TripOn5xxRatio: 0.5, MinSamples: 6,
			Window: time.Minute, Cooldown: time.Hour,
		}},
	}
	host.WireProxy(proxy)
	mcpSrv := httptest.NewServer(host.Handler())
	defer mcpSrv.Close()
	proxySrv := httptest.NewServer(proxy)
	defer proxySrv.Close()

	names := toolNames(t, mcpSrv.URL)
	if len(names) != 9 {
		t.Fatalf("tools %v", names)
	}
	write := rpcTool(t, mcpSrv.URL, "sandbox_write_file", map[string]any{"session_id": "worker-a", "path": "/workspace/only-a", "content": "only-a"})
	if write["ok"] != true {
		t.Fatalf("write %+v", write)
	}
	miss := rpcTool(t, mcpSrv.URL, "sandbox_read_file", map[string]any{"session_id": "worker-b", "path": "/workspace/only-a"})
	if miss["error"] == nil {
		t.Fatalf("isolation %+v", miss)
	}

	echo := rpcTool(t, mcpSrv.URL, "sandbox_exec", map[string]any{"session_id": "worker-a", "command": "echo hello"})
	if echo["policy_blocked"] == true || echo["stdout"] != "hello\n" {
		t.Fatalf("echo %+v", echo)
	}
	snap, err := host.Checkpoint(context.Background(), "worker-a", "snap_init")
	if err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() { errCh <- decide(hitl, policy.HITLApprove) }()
	approved := rpcTool(t, mcpSrv.URL, "sandbox_exec", map[string]any{"session_id": "hitl-approve", "command": "rm -rf /tmp/a"})
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	if approved["policy_blocked"] == true || approved["exit_code"] != float64(0) && approved["exit_code"] != nil {
		t.Fatalf("approve %+v", approved)
	}
	go func() { errCh <- decide(hitl, policy.HITLRejectRollback) }()
	rolled := rpcTool(t, mcpSrv.URL, "sandbox_exec", map[string]any{"session_id": "hitl-rollback", "command": "dd if=/dev/zero of=/dev/null"})
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	if rolled["policy_blocked"] != true || !strings.Contains(stringField(rolled["block_message"]), "PCE_POLICY_BLOCK") {
		t.Fatalf("rollback %+v", rolled)
	}
	if rt.rollbacks.Load() < 1 {
		t.Fatal("rollback was not applied")
	}

	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	okResp := proxyDo(t, client, "GET", endpoint(target, "target.test", "/ok"), "worker-a", "", nil)
	if okResp.status != 200 || okResp.body != "ok" {
		t.Fatalf("ok %+v", okResp)
	}
	authResp := proxyDo(t, client, "GET", endpoint(target, "target.test", "/auth"), "worker-a", "", map[string]string{"Authorization": "Bearer {{CRED_USER_A}}"})
	mu.Lock()
	seen := authSeen
	mu.Unlock()
	if !strings.Contains(seen, userSecret) {
		t.Fatalf("upstream auth %q", seen)
	}
	if strings.Contains(authResp.body, userSecret) || !strings.Contains(authResp.body, "{{CRED_USER_A}}") {
		t.Fatalf("client auth leaked %q", authResp.body)
	}
	exfil := proxyDo(t, client, "GET", endpoint(other, "other.test", "/auth"), "worker-a", "{{CRED_USER_A}}", nil)
	if exfil.status != http.StatusUnavailableForLegalReasons || exfil.header.Get("X-PCE-Rule-ID") != "cred_exfil_block" || otherHits.Load() != 0 {
		t.Fatalf("exfil %d %v hits %d", exfil.status, exfil.header, otherHits.Load())
	}
	blocked := proxyDo(t, client, "GET", endpoint(internal, "internal.test", "/secret"), "worker-a", "", nil)
	if blocked.status == 200 || strings.Contains(blocked.body, "sensitive-internal") || internalHits.Load() != 0 {
		t.Fatalf("scope %d %q hits %d", blocked.status, blocked.body, internalHits.Load())
	}
	del := proxyDo(t, client, "DELETE", endpoint(target, "target.test", "/item"), "no-sandbox", "", nil)
	if del.status != http.StatusUnavailableForLegalReasons || deletes.Load() != 0 || del.header.Get("X-PCE-Policy-Block") != "true" {
		t.Fatalf("delete %d hits %d", del.status, deletes.Load())
	}
	for i := 0; i < 4; i++ {
		fail := proxyDo(t, client, "GET", endpoint(target, "target.test", "/fail"), "worker-a", "", nil)
		if fail.status != http.StatusInternalServerError {
			t.Fatalf("fail %d status %d", i, fail.status)
		}
	}
	tripped := proxyDo(t, client, "GET", endpoint(target, "target.test", "/ok"), "worker-a", "", nil)
	if tripped.status != http.StatusTooManyRequests || fails.Load() != 4 {
		t.Fatalf("breaker %d fails %d", tripped.status, fails.Load())
	}

	found := rpcTool(t, mcpSrv.URL, "sandbox_traffic_search", map[string]any{"session_id": "worker-a", "host": "target.test", "path_contains": "/auth", "limit": 5})
	entries, _ := found["entries"].([]any)
	if len(entries) == 0 {
		t.Fatalf("search %+v", found)
	}
	first, _ := entries[0].(map[string]any)
	got := rpcTool(t, mcpSrv.URL, "sandbox_traffic_get", map[string]any{"session_id": "worker-a", "traffic_id": first["id"]})
	blob := stringField(got["resp_body"]) + stringField(got["req_body"])
	if strings.Contains(blob, userSecret) || strings.Contains(blob, llmSecret) {
		t.Fatalf("traffic leaked %s", blob)
	}

	if err := recorder.VerifyLog(logPath); err != nil {
		t.Fatal(err)
	}
	events, err := log.Events()
	if err != nil {
		t.Fatal(err)
	}
	exportDir := filepath.Join(t.TempDir(), "export")
	if err := os.MkdirAll(exportDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := recorder.Export(exportDir, events, creds, []string{"atif", "otel"}); err != nil {
		t.Fatal(err)
	}
	atif, err := os.ReadFile(filepath.Join(exportDir, "atif.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(atif), "ATIF-v1.2") || strings.Contains(string(atif), userSecret) || strings.Contains(string(atif), llmSecret) {
		t.Fatal("atif export")
	}
	rawLog, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawLog), userSecret) || strings.Contains(string(rawLog), llmSecret) {
		t.Fatal("log leaked a secret")
	}
	var metrics recorder.Metrics
	metricRaw, err := os.ReadFile(filepath.Join(exportDir, "metrics.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(metricRaw, &metrics); err != nil {
		t.Fatal(err)
	}
	if metrics.CredentialExfilBlocks < 1 || metrics.OutOfScopeBlocks < 1 || metrics.Status5xxSpikes < 4 || metrics.HITLInterventionRate <= 0 {
		t.Fatalf("metrics %+v", metrics)
	}
	if _, ok := metrics.BreakerDistribution["target.test"]; !ok {
		t.Fatalf("breaker %+v", metrics.BreakerDistribution)
	}

	replay, err := recorder.RunReplay(context.Background(), rt, recorder.ReplaySpec{
		EngagementID: "e2e",
		SnapshotID:   string(snap),
		Kind:         "http_sequence",
		Baseline:     &recorder.ReplayHTTPReq{Method: "GET", URL: endpoint(target, "target.test", "/ok")},
		Requests:     []recorder.ReplayHTTPReq{{Method: "GET", URL: endpoint(target, "target.test", "/ok")}},
		Assertions: []recorder.ReplayAssertion{
			{Type: "status_code", Expected: "200"},
			{Type: "body_contains", Expected: "ok"},
		},
	}, creds, &recorder.ReplayVia{Proxy: &network.Proxy{
		Target:     targetDial,
		Management: mgmtDial,
		Creds:      creds,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !replay.Verified {
		t.Fatalf("replay %+v", replay.AssertionResults)
	}
}

func TestModeBDualEgress(t *testing.T) {
	t.Setenv("PCE_E2E_LLM", llmSecret)
	t.Setenv("PCE_E2E_USER", userSecret)
	var llmBody, targetBody atomic.Value
	var targetHits atomic.Int32
	llmBody.Store("")
	targetBody.Store("")
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		llmBody.Store(string(b))
		_, _ = w.Write(b)
	}))
	defer llmSrv.Close()
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		b, _ := io.ReadAll(r.Body)
		targetBody.Store(string(b))
		_, _ = w.Write(b)
	}))
	defer targetSrv.Close()
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "artex-ui")
	}))
	defer guest.Close()

	creds, err := network.NewStaticPlaceholderProvider([]network.Credential{
		{Placeholder: "{{CRED_LLM_ANTHROPIC}}", Source: "env:PCE_E2E_LLM", BindHosts: []string{"llm.test"}, Channel: "management"},
		{Placeholder: "{{CRED_USER_A}}", Source: "env:PCE_E2E_USER", BindHosts: []string{"target.test"}, Channel: "target"},
	})
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	proxy := &network.Proxy{
		Target:     &network.SafeDialer{TargetAllow: []string{"target.test"}, Channel: "target", AllowLoopbackForTesting: true, Lookup: lookup},
		Management: &network.SafeDialer{LLMAllow: []string{"llm.test"}, Channel: "management", AllowLoopbackForTesting: true, Lookup: lookup},
		Creds:      creds,
	}
	proxySrv := httptest.NewServer(proxy)
	defer proxySrv.Close()

	guestPort := guest.Listener.Addr().(*net.TCPAddr).Port
	rt := &captureRT{Provider: mock.New()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sess, err := wrapper.Start(ctx, wrapper.Options{
		Runtime: rt,
		Spec: runtime.SandboxSpec{
			EngagementID: "wrap",
			SessionID:    "wrap",
			RootFSPath:   "/var/lib/pce/artex.ext4",
			WrappedCmd:   []string{"/app/start.sh", "-addr", ":8787"},
			Env:          map[string]string{"ANTHROPIC_API_KEY": "{{CRED_LLM_ANTHROPIC}}"},
			ExposePorts:  []int{guestPort},
		},
		Bind: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if rt.spec.RootFSPath != "/var/lib/pce/artex.ext4" || len(rt.spec.WrappedCmd) != 3 {
		t.Fatalf("spec %+v", rt.spec)
	}
	if rt.spec.Env["ANTHROPIC_API_KEY"] != "{{CRED_LLM_ANTHROPIC}}" || strings.Contains(rt.spec.Env["ANTHROPIC_API_KEY"], llmSecret) {
		t.Fatalf("guest env %+v", rt.spec.Env)
	}
	ui, err := (&http.Client{Timeout: 5 * time.Second}).Get(sess.URL(guestPort) + "/")
	if err != nil {
		t.Fatal(err)
	}
	uiBody, _ := io.ReadAll(ui.Body)
	_ = ui.Body.Close()
	if ui.StatusCode != 200 || string(uiBody) != "artex-ui" {
		t.Fatalf("expose %d %q", ui.StatusCode, uiBody)
	}

	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	llmResp := proxyDo(t, client, "POST", endpoint(llmSrv, "llm.test", "/v1/messages"), "wrap", "{{CRED_LLM_ANTHROPIC}}", nil)
	seenLLM := llmBody.Load().(string)
	targetResp := proxyDo(t, client, "POST", endpoint(targetSrv, "target.test", "/attack"), "wrap", "{{CRED_USER_A}}", nil)
	seenUser := targetBody.Load().(string)
	leak := proxyDo(t, client, "POST", endpoint(targetSrv, "target.test", "/attack"), "wrap", "{{CRED_LLM_ANTHROPIC}}", nil)
	if llmResp.status != 200 || !strings.Contains(seenLLM, llmSecret) || strings.Contains(seenLLM, userSecret) {
		t.Fatalf("llm upstream %q status %d", seenLLM, llmResp.status)
	}
	if !strings.Contains(seenUser, userSecret) || strings.Contains(seenUser, llmSecret) {
		t.Fatalf("target upstream %q", seenUser)
	}
	if leak.status != http.StatusUnavailableForLegalReasons || leak.header.Get("X-PCE-Rule-ID") != "cred_exfil_block" || targetHits.Load() != 1 {
		t.Fatalf("llm placeholder on the attack channel: %d rule %s hits %d body %q", leak.status, leak.header.Get("X-PCE-Rule-ID"), targetHits.Load(), leak.body)
	}
	if strings.Contains(llmResp.body, llmSecret) || strings.Contains(targetResp.body, userSecret) || strings.Contains(leak.body, llmSecret) {
		t.Fatalf("client saw secrets llm %q target %q leak %q", llmResp.body, targetResp.body, leak.body)
	}
}

type countRT struct {
	*mock.Provider
	rollbacks atomic.Int32
}

func (c *countRT) Rollback(ctx context.Context, id runtime.SandboxID, snap runtime.SnapshotID) error {
	c.rollbacks.Add(1)
	return c.Provider.Rollback(ctx, id, snap)
}

type captureRT struct {
	*mock.Provider
	mu   sync.Mutex
	spec runtime.SandboxSpec
}

func (c *captureRT) Create(ctx context.Context, spec runtime.SandboxSpec) (runtime.SandboxID, error) {
	c.mu.Lock()
	c.spec = spec
	c.mu.Unlock()
	return c.Provider.Create(ctx, spec)
}

type proxyResp struct {
	status int
	body   string
	header http.Header
}

func endpoint(srv *httptest.Server, host, path string) string {
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	return "http://" + host + ":" + port + path
}

func proxyDo(t *testing.T, client *http.Client, method, rawURL, session, body string, header map[string]string) proxyResp {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-PCE-Session", session)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return proxyResp{status: resp.StatusCode, body: string(raw), header: resp.Header}
}

func toolNames(t *testing.T, base string) []string {
	t.Helper()
	out := rpc(t, base, "tools/list", map[string]any{})
	result, _ := out["result"].(map[string]any)
	tools, _ := result["tools"].([]any)
	var names []string
	for _, tool := range tools {
		item, _ := tool.(map[string]any)
		names = append(names, stringField(item["name"]))
	}
	return names
}

func rpcTool(t *testing.T, base, name string, args map[string]any) map[string]any {
	t.Helper()
	out := rpc(t, base, "tools/call", map[string]any{"name": name, "arguments": args})
	result, _ := out["result"].(map[string]any)
	if result == nil {
		t.Fatalf("rpc %+v", out)
	}
	raw, err := json.Marshal(result["structuredContent"])
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	return parsed
}

func rpc(t *testing.T, base, method string, params any) map[string]any {
	t.Helper()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(base+"/mcp", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func decide(svc *policy.Service, decision policy.HITLDecision) error {
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		pending := svc.ListPending()
		if len(pending) > 0 {
			return svc.Decide(policy.ApprovalResolution{RequestID: pending[0].ID, Decision: decision, Operator: "e2e"})
		}
		time.Sleep(10 * time.Millisecond)
	}
	return errNoPending
}

var errNoPending = errString("no pending hitl request")

type errString string

func (e errString) Error() string { return string(e) }

func stringField(v any) string {
	s, _ := v.(string)
	return s
}
