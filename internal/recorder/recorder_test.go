package recorder

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/pentest-control-env/pce/internal/network"
	"github.com/pentest-control-env/pce/internal/runtime"
)

func TestHashChainTamperAndScrub(t *testing.T) {
	secret := "super-secret-token-value"
	t.Setenv("TARGET_TOKEN", secret)
	scrub, err := network.NewStaticPlaceholderProvider([]network.Credential{{
		Placeholder: "{{CRED_USER_A}}",
		Source:      "env:TARGET_TOKEN",
		BindHosts:   []string{"example.com"},
		Channel:     "target",
	}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	log, err := Open(path, scrub)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(secret))
	if _, err := log.Append(RecordEvent{
		EngagementID: "eng", SessionID: "sess", SandboxID: "sb", Kind: EventCommand,
		Data: map[string]string{"cmd": "echo " + secret, "b64": b64},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(RecordEvent{
		EngagementID: "eng", SessionID: "sess", SandboxID: "sb", Kind: EventHTTP,
		Data: map[string]any{
			"traffic_id": "t1",
			"method":     "POST",
			"url":        "https://example.com/api",
			"host":       "example.com",
			"status":     500,
			"req_body":   secret,
			"resp_body":  "err " + b64,
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := VerifyLog(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) || strings.Contains(string(raw), b64) {
		t.Fatal("jsonl contains a secret form")
	}
	found, err := log.SearchTraffic(TrafficQuery{Host: "example.com", Status: 500})
	if err != nil || len(found) != 1 || found[0].ID != "t1" {
		t.Fatalf("search %+v %v", found, err)
	}
	if strings.Contains(found[0].ReqBody, secret) || strings.Contains(found[0].RespBody, b64) {
		t.Fatal("traffic query leaked a secret")
	}
	got, err := log.GetTraffic("t1")
	if err != nil || got.Status != 500 || strings.Contains(got.ReqBody, secret) {
		t.Fatalf("get %+v %v", got, err)
	}
	events, err := log.Events()
	if err != nil {
		t.Fatal(err)
	}
	if err := Export(dir, events, scrub, []string{"atif", "otel"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"atif.json", "otel.json", "metrics.json"} {
		body, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), secret) || strings.Contains(string(body), b64) {
			t.Fatalf("%s leaked a secret", name)
		}
	}
	metrics := mustRead(t, filepath.Join(dir, "metrics.json"))
	if !strings.Contains(metrics, `"status_5xx_spikes": 1`) {
		t.Fatalf("metrics %s", metrics)
	}
	flipped := append([]byte{}, raw...)
	idx := bytes.Index(flipped, []byte(`"entry_hash":"`))
	if idx < 0 {
		t.Fatal("entry_hash missing")
	}
	pos := idx + len(`"entry_hash":"`) + 3
	if flipped[pos] == 'a' {
		flipped[pos] = 'b'
	} else {
		flipped[pos] = 'a'
	}
	if err := os.WriteFile(path, flipped, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyLog(path); err == nil {
		t.Fatal("expected tampered chain to fail")
	}
}

func TestAppendConcurrent(t *testing.T) {
	dir := t.TempDir()
	log, err := Open(filepath.Join(dir, "events.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := log.Append(RecordEvent{Kind: EventSnapshot, EngagementID: "e", SessionID: "s", SandboxID: "b", Data: map[string]string{"op": "checkpoint"}}); err != nil {
				t.Errorf("append %v", err)
			}
		}()
	}
	wg.Wait()
	if err := log.Verify(); err != nil {
		t.Fatal(err)
	}
	events, err := log.Events()
	if err != nil || len(events) != 20 {
		t.Fatalf("events %d %v", len(events), err)
	}
}

func TestCleanReplayLocalTarget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/attack" {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("vulnerable"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	rt := &fakeClone{}
	spec := ReplaySpec{
		EngagementID: "eng",
		SnapshotID:   "snap-1",
		Kind:         "http_sequence",
		Baseline:     &ReplayHTTPReq{Method: "GET", URL: srv.URL + "/"},
		Requests:     []ReplayHTTPReq{{Method: "POST", URL: srv.URL + "/attack", Body: "poc"}},
		Assertions: []ReplayAssertion{
			{Type: "status_code", Expected: "500"},
			{Type: "body_contains", Expected: "vulnerable"},
			{Type: "diff_from_baseline", Expected: "status"},
		},
		TimeoutSec: 5,
	}
	res, err := RunReplay(context.Background(), rt, spec, nil, &ReplayVia{Proxy: replayProxy(srv.URL)})
	if err != nil {
		t.Fatal(err)
	}
	if !rt.destroyed || !rt.cloned {
		t.Fatalf("clone lifecycle cloned=%v destroyed=%v", rt.cloned, rt.destroyed)
	}
	if !res.Verified {
		t.Fatalf("not verified %+v diff %s", res.AssertionResults, res.DiffSummary)
	}
	if res.BaselineTraffic == nil || res.BaselineTraffic.Status != 200 {
		t.Fatalf("baseline %+v", res.BaselineTraffic)
	}
	if len(res.AttackTraffic) != 1 || res.AttackTraffic[0].Status != 500 {
		t.Fatalf("attack %+v", res.AttackTraffic)
	}
	if !strings.Contains(res.DiffSummary, "status_changed=true") || !strings.Contains(res.DiffSummary, "body_changed=true") {
		t.Fatalf("diff %s", res.DiffSummary)
	}
}

func TestSamplePoCParses(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "poc-sample.json"))
	if err != nil {
		t.Fatal(err)
	}
	var spec ReplaySpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	if spec.Kind != "script" || spec.SnapshotID != "snap_init" {
		t.Fatalf("%+v", spec)
	}
}

type fakeClone struct {
	cloned    bool
	destroyed bool
}

func (f *fakeClone) Clone(ctx context.Context, snap runtime.SnapshotID, spec runtime.SandboxSpec) (runtime.SandboxID, error) {
	f.cloned = true
	return "clone-1", nil
}
func (f *fakeClone) Exec(ctx context.Context, id runtime.SandboxID, req runtime.ExecReq) (*runtime.ExecResult, error) {
	return &runtime.ExecResult{Stdout: "verified-ok\n"}, nil
}
func (f *fakeClone) Destroy(ctx context.Context, id runtime.SandboxID) error {
	f.destroyed = true
	return nil
}

func TestScriptReplayFillsAttackTraffic(t *testing.T) {
	dir := t.TempDir()
	log, err := Open(filepath.Join(dir, "events.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(RecordEvent{
		EngagementID: "eng", SessionID: "replay-fixed", SandboxID: "sb", Kind: EventHTTP,
		Data: map[string]any{"traffic_id": "t-replay", "method": "GET", "url": "http://target.test/ok", "status": 200, "resp_body": "from-log"},
	}); err != nil {
		t.Fatal(err)
	}
	res, err := RunReplay(context.Background(), &fakeClone{}, ReplaySpec{
		EngagementID: "eng", SnapshotID: "snap-1", Kind: "script", Script: "echo hi", ReplayID: "replay-fixed",
	}, nil, &ReplayVia{Log: log})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.AttackTraffic) != 1 || res.AttackTraffic[0].ID != "t-replay" || res.AttackTraffic[0].RespBody != "from-log" {
		t.Fatalf("attack %+v", res.AttackTraffic)
	}
}

func TestHTTPReplayRequiresProxy(t *testing.T) {
	_, err := RunReplay(context.Background(), &fakeClone{}, ReplaySpec{
		Kind: "http_sequence", Requests: []ReplayHTTPReq{{Method: "GET", URL: "http://127.0.0.1/"}},
	}, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "split-egress") {
		t.Fatalf("err %v", err)
	}
}

func replayProxy(raw string) http.Handler {
	u, err := url.Parse(raw)
	if err != nil {
		panic(err)
	}
	return &network.Proxy{Target: &network.SafeDialer{
		TargetAllow:             []string{u.Hostname()},
		AllowLoopbackForTesting: true,
		Channel:                 "target",
	}}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
