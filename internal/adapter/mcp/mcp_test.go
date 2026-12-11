package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/pentest-control-env/pce/internal/config"
	"github.com/pentest-control-env/pce/internal/policy"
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
}
