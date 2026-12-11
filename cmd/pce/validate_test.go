package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateCommand(t *testing.T) {
	root := repoRoot(t)
	prod := filepath.Join(root, "examples", "engagement.prod-safe.yaml")
	var out bytes.Buffer
	cmd := newRootCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"validate", "-f", prod})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `valid engagement "corp-staging-audit"`) || !strings.Contains(out.String(), "prod-safe") {
		t.Fatalf("stdout %q", out.String())
	}

	dir := t.TempDir()
	bad := filepath.Join(dir, "engagement.yaml")
	if err := os.WriteFile(bad, []byte("apiVersion: pce.io/v1alpha1\nkind: Engagement\nmetadata:\n  name: bad\nspec:\n  profile: prod-safe\n  runtime:\n    provider: mock\n  network:\n    proxy_listen: \"127.0.0.1:1\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	cmd = newRootCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"validate", "-f", bad})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "target_allow") {
		t.Fatalf("err %v out %s", err, out.String())
	}

	out.Reset()
	cmd = newRootCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"validate"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "file") {
		t.Fatalf("missing flag %v", err)
	}

	out.Reset()
	cmd = newRootCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"validate", "-h"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "-f") || !strings.Contains(out.String(), "engagement.yaml") {
		t.Fatalf("help %q", out.String())
	}
}

func TestValidateArtexExample(t *testing.T) {
	artex := filepath.Join(repoRoot(t), "examples", "engagement.artex-wrap.yaml")
	cmd := newRootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"validate", "-f", artex})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "artex-blackbox-wrap") {
		t.Fatalf("stdout %q", out.String())
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
