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
	"strings"
	"sync"
	"testing"

	"github.com/pentest-control-env/pce/internal/runtime"
)

type apiCall struct {
	Method string
	Path   string
	Body   map[string]any
}

type apiMock struct {
	mu    sync.Mutex
	state string
	calls []apiCall
}

func (m *apiMock) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, apiCall{Method: r.Method, Path: r.URL.Path, Body: body})
	switch r.Method + " " + r.URL.Path {
	case "PUT /actions":
		if m.state != "" {
			http.Error(w, "already started", http.StatusBadRequest)
			return
		}
		m.state = "running"
	case "PATCH /vm":
		state, _ := body["state"].(string)
		if state == "Paused" && m.state != "running" {
			http.Error(w, "not running", http.StatusBadRequest)
			return
		}
		if state == "Resumed" && m.state != "paused" {
			http.Error(w, "not paused", http.StatusBadRequest)
			return
		}
		if state == "Paused" {
			m.state = "paused"
		}
		if state == "Resumed" {
			m.state = "running"
		}
	case "PUT /snapshot/create":
		if m.state != "paused" {
			http.Error(w, "not paused", http.StatusBadRequest)
			return
		}
	case "PUT /snapshot/load":
		if m.state != "" {
			http.Error(w, "not fresh", http.StatusBadRequest)
			return
		}
		m.state = "running"
	}
	w.WriteHeader(http.StatusNoContent)
}

func (m *apiMock) resetProcess() {
	m.mu.Lock()
	m.state = ""
	m.mu.Unlock()
}

func (m *apiMock) paths() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.calls))
	for i, c := range m.calls {
		out[i] = c.Method + " " + c.Path
	}
	return out
}

func (m *apiMock) body(path string) map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.calls {
		if c.Path == path {
			return c.Body
		}
	}
	return nil
}

func TestProviderLifecycleAgainstMockAPI(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.ext4")
	kernel := filepath.Join(dir, "vmlinux")
	if err := os.WriteFile(base, []byte("base-rootfs"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kernel, []byte("kernel"), 0o644); err != nil {
		t.Fatal(err)
	}
	mock := &apiMock{}
	p, err := New(Options{
		StateDir: filepath.Join(dir, "state"),
		StartVM: func(ctx context.Context, apiSock, vsockSock string) (func(), error) {
			mock.resetProcess()
			return startMockVM(apiSock, vsockSock, mock)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	spec := runtime.SandboxSpec{
		KernelPath: kernel,
		RootFSPath: base,
		WorkDir:    "/workspace",
		WrappedCmd: []string{"/app/start.sh", "-addr", ":8787"},
		NetDevice: &runtime.NetDeviceSpec{
			TapName:  "tap-pce01",
			GuestIP:  "172.16.10.2/30",
			HostIP:   "172.16.10.1/30",
			GuestMAC: "06:00:ac:00:00:01",
		},
	}
	ctx := context.Background()
	id, err := p.Create(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if p.Name() != "firecracker" {
		t.Fatal(p.Name())
	}
	baseNow, err := os.ReadFile(base)
	if err != nil || string(baseNow) != "base-rootfs" {
		t.Fatalf("base mutated %q %v", baseNow, err)
	}
	wantBoot := []string{
		"PUT /machine-config",
		"PUT /boot-source",
		"PUT /drives/rootfs",
		"PUT /network-interfaces/eth0",
		"PUT /vsock",
		"PUT /actions",
	}
	got := mock.paths()
	if strings.Join(got, ",") != strings.Join(wantBoot, ",") {
		t.Fatalf("boot sequence %v", got)
	}
	boot := mock.body("/boot-source")
	args, _ := boot["boot_args"].(string)
	if !strings.Contains(args, "ip=172.16.10.2::172.16.10.1:255.255.255.252::eth0:off") || !strings.Contains(args, "init=/sbin/pce-init") {
		t.Fatalf("boot args %q", args)
	}
	if !strings.Contains(args, "pce.wrapped=") {
		t.Fatalf("wrapped command missing from boot args %q", args)
	}
	if strings.Contains(args, "CRED") || strings.Contains(args, "AKIA") {
		t.Fatalf("boot args look like they carry a credential: %q", args)
	}
	drive := mock.body("/drives/rootfs")
	drivePath, _ := drive["path_on_host"].(string)
	if drivePath == base || !strings.HasSuffix(drivePath, "rootfs.ext4") {
		t.Fatalf("drive path %q", drivePath)
	}
	vsockBody := mock.body("/vsock")
	if vsockBody["guest_cid"] != float64(3) {
		t.Fatalf("cid %#v", vsockBody["guest_cid"])
	}
	if drive["is_read_only"] != false {
		t.Fatal("root drive must be writable")
	}

	res, err := p.Exec(ctx, id, runtime.ExecReq{Command: "echo", Args: []string{"hello"}})
	if err != nil || res.Stdout != "hello\n" {
		t.Fatalf("exec %+v %v", res, err)
	}
	file, err := p.ReadFile(ctx, id, "/workspace/a.txt", 0)
	if err != nil || string(file) != "file-bytes" {
		t.Fatalf("read %q %v", file, err)
	}

	if err := p.Pause(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Exec(ctx, id, runtime.ExecReq{Command: "echo"}); !isErr(err, ErrPaused) {
		t.Fatalf("exec while paused: %v", err)
	}
	if err := p.Pause(ctx, id); !isErr(err, ErrPaused) {
		t.Fatalf("double pause %v", err)
	}
	snap, err := p.Checkpoint(ctx, id, "clean")
	if err != nil {
		t.Fatal(err)
	}
	if !containsAll(mock.paths(), "PATCH /vm", "PUT /snapshot/create") {
		t.Fatalf("checkpoint calls %v", mock.paths())
	}
	if err := p.Resume(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := p.Resume(ctx, id); !isErr(err, ErrNotPaused) {
		t.Fatalf("double resume %v", err)
	}

	if err := os.Chmod(base, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base, []byte("mutated-base"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := p.Rollback(ctx, id, snap); err != nil {
		t.Fatal(err)
	}
	if !containsAll(mock.paths(), "PUT /snapshot/load") {
		t.Fatalf("rollback calls %v", mock.paths())
	}
	restored, err := os.ReadFile(filepath.Join(p.opts.StateDir, string(id), "rootfs.ext4"))
	if err != nil || string(restored) != "base-rootfs" {
		t.Fatalf("restored disk %q %v", restored, err)
	}

	cloneSpec := spec
	cloneSpec.NetDevice = &runtime.NetDeviceSpec{
		TapName: "tap-clone", GuestIP: "172.16.10.6/30", HostIP: "172.16.10.5/30", GuestMAC: "06:00:ac:00:00:02",
	}
	cloneSpec.RootFSPath = base
	cloneID, err := p.Clone(ctx, snap, cloneSpec)
	if err != nil {
		t.Fatal(err)
	}
	if cloneID == id {
		t.Fatal("clone reused the sandbox id")
	}
	var sawCloneTap bool
	mock.mu.Lock()
	for _, call := range mock.calls {
		if call.Path == "/network-interfaces/eth0" && call.Body["host_dev_name"] == "tap-clone" {
			sawCloneTap = true
		}
	}
	mock.mu.Unlock()
	if !sawCloneTap {
		t.Fatal("clone did not boot with its own TAP")
	}
	cloneDisk, err := os.ReadFile(filepath.Join(p.opts.StateDir, string(cloneID), "rootfs.ext4"))
	if err != nil || string(cloneDisk) != "base-rootfs" {
		t.Fatalf("clone disk %q %v", cloneDisk, err)
	}
	if err := p.Destroy(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := p.Destroy(ctx, id); !isErr(err, ErrDestroyed) {
		t.Fatalf("second destroy %v", err)
	}
}

func startMockVM(apiSock, vsockSock string, mock *apiMock) (func(), error) {
	_ = os.Remove(apiSock)
	_ = os.Remove(vsockSock)
	apiLn, err := net.Listen("unix", apiSock)
	if err != nil {
		return nil, err
	}
	vsockLn, err := net.Listen("unix", vsockSock)
	if err != nil {
		apiLn.Close()
		return nil, err
	}
	srv := &http.Server{Handler: mock}
	go srv.Serve(apiLn)
	go serveMockAgent(vsockLn)
	return func() {
		_ = srv.Close()
		_ = apiLn.Close()
		_ = vsockLn.Close()
	}, nil
}

func serveMockAgent(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			line, err := readHandshakeLine(conn)
			if err != nil || !strings.HasPrefix(line, "CONNECT ") {
				return
			}
			if _, err := conn.Write([]byte("OK 1073741824\n")); err != nil {
				return
			}
			_ = runtime.Serve(context.Background(), conn, mockGuest)
		}(conn)
	}
}

func mockGuest(ctx context.Context, req runtime.Request) (any, error) {
	switch req.Method {
	case runtime.MethodPing:
		return runtime.PingResult{Pong: true}, nil
	case runtime.MethodExec:
		var p runtime.ExecParams
		if err := runtime.DecodeParams(req.Params, &p); err != nil {
			return nil, err
		}
		return runtime.ExecOutput{Stdout: strings.Join(p.Args, " ") + "\n"}, nil
	case runtime.MethodFSRead:
		return runtime.FSReadResult{DataB64: "ZmlsZS1ieXRlcw=="}, nil
	default:
		return nil, errUnsupported(req.Method)
	}
}

type unsupported string

func errUnsupported(method string) error { return unsupported(method) }

func (u unsupported) Error() string { return "unsupported " + string(u) }

func TestDestroyRemovesDiskCopy(t *testing.T) {
	dir := t.TempDir()
	p, err := New(Options{StateDir: dir, StartVM: func(ctx context.Context, apiSock, vsockSock string) (func(), error) {
		return func() {}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	vmDir := filepath.Join(dir, "sb")
	if err := os.MkdirAll(vmDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vmDir, "rootfs.ext4"), []byte("disk"), 0o644); err != nil {
		t.Fatal(err)
	}
	p.vms[runtime.SandboxID("sb")] = &vm{id: "sb", dir: vmDir}
	if err := p.Destroy(context.Background(), "sb"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(vmDir); !os.IsNotExist(err) {
		t.Fatalf("disk copy remains: %v", err)
	}
}

func containsAll(got []string, want ...string) bool {
	seen := map[string]bool{}
	for _, g := range got {
		seen[g] = true
	}
	for _, w := range want {
		if !seen[w] {
			return false
		}
	}
	return true
}

func isErr(err, target error) bool {
	return err != nil && (err == target || strings.Contains(err.Error(), target.Error()))
}
