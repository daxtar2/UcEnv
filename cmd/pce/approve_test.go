package main

import (
	"context"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pentest-control-env/pce/internal/policy"
	"github.com/pentest-control-env/pce/internal/runtime"
)

func TestApproveCLI(t *testing.T) {
	rt := &cliRT{}
	svc, err := policy.NewService(rt, "reject", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(svc.Handler())
	defer api.Close()
	go func() {
		_, _ = svc.Request(context.Background(), policy.Input{SandboxID: "sb", RuleID: "prod-safe-block-delete", Kind: "network"})
	}()
	deadline := time.Now().Add(2 * time.Second)
	var id string
	for time.Now().Before(deadline) {
		pending := svc.ListPending()
		if len(pending) > 0 {
			id = pending[0].ID
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if id == "" {
		t.Fatal("no pending request")
	}
	cmd := newRootCmd()
	var out strings.Builder
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"approve", "--api", api.URL})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "prod-safe-block-delete") {
		t.Fatalf("list %s", out.String())
	}
	out.Reset()
	cmd = newRootCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"approve", "--api", api.URL, "--id", id, "--decision", "reject", "--operator", "ada"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "reject") {
		t.Fatalf("decide %s", out.String())
	}
	cmd = newRootCmd()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"approve", "--api", api.URL, "--id", id, "--decision", "allow"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Fatalf("allow err %v", err)
	}
}

type cliRT struct{}

func (cliRT) Pause(ctx context.Context, id runtime.SandboxID) error { return nil }
func (cliRT) Checkpoint(ctx context.Context, id runtime.SandboxID, label string) (runtime.SnapshotID, error) {
	return "snap", nil
}
func (cliRT) Resume(ctx context.Context, id runtime.SandboxID) error { return nil }
func (cliRT) Rollback(ctx context.Context, id runtime.SandboxID, snap runtime.SnapshotID) error {
	return nil
}
func (cliRT) Destroy(ctx context.Context, id runtime.SandboxID) error { return nil }
