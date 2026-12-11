//go:build linux

package firecracker

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/pentest-control-env/pce/internal/runtime"
)

func TestFCClientREST(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "fc.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type hit struct {
		Method string
		Path   string
		Body   map[string]any
	}
	var (
		mu   sync.Mutex
		hits []hit
	)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		mu.Lock()
		hits = append(hits, hit{Method: r.Method, Path: r.URL.Path, Body: body})
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})}
	go srv.Serve(ln)
	defer srv.Close()

	c := NewFCClient(sock)
	ctx := context.Background()
	if err := c.PutMachineConfig(ctx, 2, 1024); err != nil {
		t.Fatal(err)
	}
	if err := c.PutBootSource(ctx, "/vmlinux", "console=ttyS0"); err != nil {
		t.Fatal(err)
	}
	if err := c.PutRootDrive(ctx, "/images/cow.ext4"); err != nil {
		t.Fatal(err)
	}
	if err := c.PutNetwork(ctx, &runtime.NetDeviceSpec{TapName: "tap0", GuestMAC: "06:00:00:00:00:01"}); err != nil {
		t.Fatal(err)
	}
	if err := c.PutVsock(ctx, 3, "/run/vsock.sock"); err != nil {
		t.Fatal(err)
	}
	if err := c.InstanceStart(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.PatchVM(ctx, "Paused"); err != nil {
		t.Fatal(err)
	}
	if err := c.PatchVM(ctx, "Resumed"); err != nil {
		t.Fatal(err)
	}
	if err := c.PutSnapshotCreate(ctx, "/snap/vmstate", "/snap/mem"); err != nil {
		t.Fatal(err)
	}
	if err := c.PutSnapshotLoad(ctx, "/snap/vmstate", "/snap/mem"); err != nil {
		t.Fatal(err)
	}

	want := []string{
		"PUT /machine-config",
		"PUT /boot-source",
		"PUT /drives/rootfs",
		"PUT /network-interfaces/eth0",
		"PUT /vsock",
		"PUT /actions",
		"PATCH /vm",
		"PATCH /vm",
		"PUT /snapshot/create",
		"PUT /snapshot/load",
	}
	mu.Lock()
	defer mu.Unlock()
	if len(hits) != len(want) {
		t.Fatalf("hits %d", len(hits))
	}
	for i, path := range want {
		if hits[i].Method+" "+hits[i].Path != path {
			t.Fatalf("call %d = %s %s", i, hits[i].Method, hits[i].Path)
		}
	}
	if hits[0].Body["vcpu_count"] != float64(2) || hits[0].Body["mem_size_mib"] != float64(1024) || hits[0].Body["smt"] != false {
		t.Fatalf("machine %#v", hits[0].Body)
	}
	if hits[2].Body["drive_id"] != "rootfs" || hits[2].Body["is_root_device"] != true || hits[2].Body["is_read_only"] != false {
		t.Fatalf("drive %#v", hits[2].Body)
	}
	if hits[4].Body["guest_cid"] != float64(3) || hits[4].Body["uds_path"] != "/run/vsock.sock" {
		t.Fatalf("vsock %#v", hits[4].Body)
	}
	if hits[5].Body["action_type"] != "InstanceStart" {
		t.Fatalf("action %#v", hits[5].Body)
	}
	if hits[6].Body["state"] != "Paused" || hits[7].Body["state"] != "Resumed" {
		t.Fatalf("vm states %#v %#v", hits[6].Body, hits[7].Body)
	}
	if hits[8].Body["snapshot_type"] != "Full" || hits[8].Body["snapshot_path"] != "/snap/vmstate" || hits[8].Body["mem_file_path"] != "/snap/mem" {
		t.Fatalf("snap create %#v", hits[8].Body)
	}
	mem, _ := hits[9].Body["mem_backend"].(map[string]any)
	if hits[9].Body["enable_diff_snapshots"] != false || hits[9].Body["resume_vm"] != true || mem["backend_type"] != "File" || mem["backend_path"] != "/snap/mem" {
		t.Fatalf("snap load %#v", hits[9].Body)
	}
}

func TestCopyRootFSLeavesBaseUntouched(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "base.ext4")
	dst := filepath.Join(dir, "cow.ext4")
	payload := []byte("base-image-bytes")
	if err := os.WriteFile(src, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(src, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := CopyRootFS(src, dst); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(src)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("base changed %q %v", got, err)
	}
	info, err := os.Stat(src)
	if err != nil || info.Mode().Perm() != 0o444 {
		t.Fatalf("base mode %v %v", info, err)
	}
	copied, err := os.ReadFile(dst)
	if err != nil || string(copied) != string(payload) {
		t.Fatalf("copy %q %v", copied, err)
	}
	a, _ := os.Stat(src)
	b, _ := os.Stat(dst)
	if os.SameFile(a, b) {
		t.Fatal("copy aliased the base inode")
	}
}
