package mock

import (
	"errors"
	"os"
	"testing"
)

func TestMemFSWriteReadList(t *testing.T) {
	fs := newMemFS()
	if err := fs.mkdirAll("/workspace/sub", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := fs.writeFile("/workspace/sub/a.txt", []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := fs.readFile("/workspace/sub/../sub/a.txt", 0)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello" {
		t.Fatalf("got %q", got)
	}
	truncated, err := fs.readFile("/workspace/sub/a.txt", 2)
	if err != nil || string(truncated) != "he" {
		t.Fatalf("truncated %q err %v", truncated, err)
	}
	entries, err := fs.listDir("/workspace/sub")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name != "a.txt" || entries[0].IsDir || entries[0].Mode != "-rw-------" || entries[0].Size != 5 {
		t.Fatalf("entries %+v", entries)
	}
	root, err := fs.listDir("/")
	if err != nil {
		t.Fatal(err)
	}
	if len(root) != 1 || root[0].Name != "workspace" || !root[0].IsDir || root[0].Mode != "drwxr-xr-x" {
		t.Fatalf("root %+v", root)
	}
}

func TestMemFSErrorsAndClone(t *testing.T) {
	fs := newMemFS()
	if err := fs.mkdirAll("/workspace", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := fs.writeFile("/missing/a", []byte("x"), 0); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("parent: %v", err)
	}
	if err := fs.writeFile("/workspace", []byte("x"), 0); err == nil {
		t.Fatal("expected directory write to fail")
	}
	if _, err := fs.readFile("/nope", 0); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	if err := fs.mkdir("/workspace/d", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := fs.mkdir("/workspace/d", 0o755); err == nil {
		t.Fatal("expected exist")
	}
	if err := fs.remove("/workspace/d", false, false); err == nil {
		t.Fatal("expected rm of a directory without -r to fail")
	}
	if err := fs.remove("/workspace/d", true, false); err != nil {
		t.Fatal(err)
	}
	if err := fs.writeFile("/workspace/a.txt", []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	clone := fs.clone()
	if err := fs.writeFile("/workspace/a.txt", []byte("v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := clone.readFile("/workspace/a.txt", 0)
	if err != nil || string(got) != "v1" {
		t.Fatalf("clone saw %q err %v", got, err)
	}
	if err := fs.remove("/", true, true); err == nil {
		t.Fatal("expected refuse root")
	}
}

func TestMemFSCopyMoveRemove(t *testing.T) {
	fs := newMemFS()
	if err := fs.mkdirAll("/workspace/nested", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := fs.writeFile("/workspace/nested/a.txt", []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fs.copyPath("/workspace/nested", "/workspace/copy", true); err != nil {
		t.Fatal(err)
	}
	got, err := fs.readFile("/workspace/copy/a.txt", 0)
	if err != nil || string(got) != "data" {
		t.Fatalf("copy %q %v", got, err)
	}
	if err := fs.copyPath("/workspace/nested", "/workspace/nested/child", true); err == nil {
		t.Fatal("expected copy-into-self to fail")
	}
	if err := fs.rename("/workspace/copy/a.txt", "/workspace/moved.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.readFile("/workspace/copy/a.txt", 0); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("source still present: %v", err)
	}
	got, err = fs.readFile("/workspace/moved.txt", 0)
	if err != nil || string(got) != "data" {
		t.Fatalf("moved %q %v", got, err)
	}
	if err := fs.remove("/workspace/nested", true, false); err != nil {
		t.Fatal(err)
	}
	if err := fs.remove("/workspace/missing", false, true); err != nil {
		t.Fatal(err)
	}
	if err := fs.remove("/workspace/missing", false, false); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rm: %v", err)
	}
}
