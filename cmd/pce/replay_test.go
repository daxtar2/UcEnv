package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestReplayCommand(t *testing.T) {
	dir := t.TempDir()
	eng := filepath.Join(dir, "engagement.yaml")
	poc := filepath.Join(dir, "poc.json")
	out := filepath.Join(dir, "result.json")
	engYAML := strings.Replace(minimalEngagement, `provider: mock`, "provider: mock\n    work_dir: /workspace", 1)
	engYAML = strings.Replace(engYAML, `target_allow:
      - "example.com:443"`, "target_allow:\n      - \"example.com:443\"\n  recorder:\n    output_dir: "+strconv.Quote(dir), 1)
	if err := os.WriteFile(eng, []byte(engYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(poc, []byte(`{
  "engagement_id": "unit",
  "snapshot_id": "snap_init",
  "kind": "script",
  "interpreter": "bash",
  "script": "echo verified-ok",
  "assertions": [
    {"type": "exit_code", "expected": "0"},
    {"type": "body_contains", "expected": "verified-ok"}
  ]
}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := newRootCmd()
	var buf strings.Builder
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"replay", "-f", eng, "--poc", poc, "--out", out})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"verified": true`) {
		t.Fatalf("result %s", body)
	}
	if !strings.Contains(buf.String(), "verified=true") {
		t.Fatalf("stdout %s", buf.String())
	}
}

const minimalEngagement = `apiVersion: pce.io/v1alpha1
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
`
