//go:build linux

package firecracker

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pentest-control-env/pce/internal/runtime"
)

var (
	ErrNotFound         = errors.New("firecracker: sandbox not found")
	ErrSnapshotNotFound = errors.New("firecracker: snapshot not found")
	ErrPaused           = errors.New("firecracker: sandbox is paused")
	ErrDestroyed        = errors.New("firecracker: sandbox is destroyed")
	ErrNotPaused        = errors.New("firecracker: sandbox is not paused")
)

// Provider is the Linux Firecracker RuntimeProvider.
// Guest exec, PTY, and filesystem calls go through ControlTransport to pce-agentd.
type Provider struct {
	opts      Options
	mu        sync.Mutex
	vms       map[runtime.SandboxID]*vm
	snaps     map[runtime.SnapshotID]*snapshot
	transport *VsockTransport
	nextCID   uint32
}

type vm struct {
	mu        sync.Mutex
	id        runtime.SandboxID
	spec      runtime.SandboxSpec
	dir       string
	apiSock   string
	vsockSock string
	cowPath   string
	stop      func()
	paused    bool
	destroyed bool
	cid       uint32
}

type snapshot struct {
	id        runtime.SnapshotID
	sandboxID runtime.SandboxID
	label     string
	disk      string
	vmstate   string
	mem       string
	paused    bool
}

var _ runtime.RuntimeProvider = (*Provider)(nil)

// New returns a Firecracker provider. The real process is started unless Options.StartVM is set.
func New(opts Options) (*Provider, error) {
	if opts.StateDir == "" {
		opts.StateDir = filepath.Join(os.TempDir(), "pce")
	}
	if opts.FirecrackerBin == "" {
		opts.FirecrackerBin = "firecracker"
	}
	p := &Provider{
		opts:      opts,
		vms:       map[runtime.SandboxID]*vm{},
		snaps:     map[runtime.SnapshotID]*snapshot{},
		transport: &VsockTransport{},
		nextCID:   3,
	}
	return p, nil
}

// Transport is the host vsock ControlTransport for this provider.
func (p *Provider) Transport() runtime.ControlTransport { return p.transport }

func (p *Provider) Name() string { return "firecracker" }

func (p *Provider) Create(ctx context.Context, spec runtime.SandboxSpec) (runtime.SandboxID, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := validateBootSpec(spec, true); err != nil {
		return "", err
	}
	id, err := newSandboxID()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(p.opts.StateDir, string(id))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	cow := filepath.Join(dir, "rootfs.ext4")
	if err := CopyRootFS(spec.RootFSPath, cow); err != nil {
		return "", err
	}
	tryInjectCA(cow, spec.CACertPEM)
	vm := &vm{
		id:        id,
		spec:      cloneSpec(spec),
		dir:       dir,
		apiSock:   filepath.Join(dir, "fc.sock"),
		vsockSock: filepath.Join(dir, "vsock.sock"),
		cowPath:   cow,
		cid:       p.allocCID(),
	}
	stop, err := p.start(ctx, vm.apiSock, vm.vsockSock)
	if err != nil {
		return "", err
	}
	vm.stop = stop
	if err := p.boot(ctx, vm, cow); err != nil {
		stop()
		return "", err
	}
	p.mu.Lock()
	p.vms[id] = vm
	p.mu.Unlock()
	p.transport.Set(id, vm.vsockSock)
	if err := p.waitReady(ctx, id); err != nil {
		_ = p.Destroy(context.Background(), id)
		return "", err
	}
	return id, nil
}

func (p *Provider) Exec(ctx context.Context, id runtime.SandboxID, req runtime.ExecReq) (*runtime.ExecResult, error) {
	env, work, err := p.guestEnv(id, req.WorkDir, req.Env)
	if err != nil {
		return nil, err
	}
	var out runtime.ExecOutput
	err = p.callGuest(ctx, id, "exec-1", runtime.MethodExec, runtime.ExecParams{
		Command:    req.Command,
		Args:       req.Args,
		WorkDir:    work,
		Env:        env,
		TimeoutMs:  req.Timeout.Milliseconds(),
		MaxOutByte: req.MaxOutByte,
	}, &out)
	if err != nil {
		return nil, err
	}
	return &runtime.ExecResult{
		ExitCode:   out.ExitCode,
		Stdout:     out.Stdout,
		Stderr:     out.Stderr,
		Truncated:  out.Truncated,
		DurationMs: out.DurationMs,
		TimedOut:   out.TimedOut,
	}, nil
}

func (p *Provider) OpenPTY(ctx context.Context, id runtime.SandboxID, opts runtime.PTYOpts) (runtime.PTYSession, error) {
	var opened runtime.PTYOpenResult
	if err := p.callGuest(ctx, id, "pty-open", runtime.MethodPTYOpen, runtime.PTYOpenParams{
		Command: opts.Command,
		Args:    opts.Args,
		WorkDir: opts.WorkDir,
		Rows:    opts.Rows,
		Cols:    opts.Cols,
	}, &opened); err != nil {
		return nil, err
	}
	return &remotePTY{p: p, sandbox: id, id: opened.PTYID}, nil
}

func (p *Provider) ReadFile(ctx context.Context, id runtime.SandboxID, path string, maxBytes int64) ([]byte, error) {
	var out runtime.FSReadResult
	if err := p.callGuest(ctx, id, "fs-read", runtime.MethodFSRead, runtime.FSReadParams{
		Path: path, MaxBytes: maxBytes,
	}, &out); err != nil {
		return nil, err
	}
	return decodeB64(out.DataB64)
}

func (p *Provider) WriteFile(ctx context.Context, id runtime.SandboxID, path string, data []byte, perm uint32) error {
	var out runtime.OKResult
	return p.callGuest(ctx, id, "fs-write", runtime.MethodFSWrite, runtime.FSWriteParams{
		Path: path, DataB64: encodeB64(data), Perm: perm,
	}, &out)
}

func (p *Provider) ListDir(ctx context.Context, id runtime.SandboxID, path string) ([]runtime.FileInfo, error) {
	var out runtime.FSListResult
	if err := p.callGuest(ctx, id, "fs-list", runtime.MethodFSList, runtime.FSListParams{Path: path}, &out); err != nil {
		return nil, err
	}
	if out.Entries == nil {
		out.Entries = []runtime.FileInfo{}
	}
	return out.Entries, nil
}

func (p *Provider) Pause(ctx context.Context, id runtime.SandboxID) error {
	vm, err := p.lookup(id)
	if err != nil {
		return err
	}
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if vm.destroyed {
		return ErrDestroyed
	}
	if vm.paused {
		return ErrPaused
	}
	if err := NewFCClient(vm.apiSock).PatchVM(ctx, "Paused"); err != nil {
		return err
	}
	vm.paused = true
	return nil
}

func (p *Provider) Resume(ctx context.Context, id runtime.SandboxID) error {
	vm, err := p.lookup(id)
	if err != nil {
		return err
	}
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if vm.destroyed {
		return ErrDestroyed
	}
	if !vm.paused {
		return ErrNotPaused
	}
	if err := NewFCClient(vm.apiSock).PatchVM(ctx, "Resumed"); err != nil {
		return err
	}
	vm.paused = false
	return nil
}

func (p *Provider) Checkpoint(ctx context.Context, id runtime.SandboxID, label string) (runtime.SnapshotID, error) {
	vm, err := p.lookup(id)
	if err != nil {
		return "", err
	}
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if vm.destroyed {
		return "", ErrDestroyed
	}
	snapID, err := newSnapshotID()
	if err != nil {
		return "", err
	}
	snapDir := filepath.Join(vm.dir, "snaps", string(snapID))
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		return "", err
	}
	wasPaused := vm.paused
	client := NewFCClient(vm.apiSock)
	if !vm.paused {
		if err := client.PatchVM(ctx, "Paused"); err != nil {
			return "", err
		}
		vm.paused = true
	}
	vmstate := filepath.Join(snapDir, "vmstate")
	mem := filepath.Join(snapDir, "mem")
	disk := filepath.Join(snapDir, "rootfs.ext4")
	if err := client.PutSnapshotCreate(ctx, vmstate, mem); err != nil {
		return "", err
	}
	if err := CopyRootFS(vm.cowPath, disk); err != nil {
		return "", err
	}
	if !wasPaused {
		if err := client.PatchVM(ctx, "Resumed"); err != nil {
			return "", err
		}
		vm.paused = false
	}
	snap := &snapshot{
		id: snapID, sandboxID: vm.id, label: label,
		disk: disk, vmstate: vmstate, mem: mem, paused: wasPaused,
	}
	p.mu.Lock()
	p.snaps[snapID] = snap
	p.mu.Unlock()
	return snapID, nil
}

func (p *Provider) Rollback(ctx context.Context, id runtime.SandboxID, snapID runtime.SnapshotID) error {
	vm, err := p.lookup(id)
	if err != nil {
		return err
	}
	p.mu.Lock()
	snap := p.snaps[snapID]
	p.mu.Unlock()
	if snap == nil {
		return ErrSnapshotNotFound
	}
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if vm.destroyed {
		return ErrDestroyed
	}
	if vm.stop != nil {
		vm.stop()
		vm.stop = nil
	}
	if err := os.Remove(vm.cowPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := CopyRootFS(snap.disk, vm.cowPath); err != nil {
		return err
	}
	stop, err := p.start(ctx, vm.apiSock, vm.vsockSock)
	if err != nil {
		return err
	}
	vm.stop = stop
	if err := waitPath(ctx, vm.apiSock); err != nil {
		return err
	}
	// resume_vm is true in the load body, which is the Resume step.
	if err := NewFCClient(vm.apiSock).PutSnapshotLoad(ctx, snap.vmstate, snap.mem); err != nil {
		return err
	}
	vm.paused = false
	return nil
}

func (p *Provider) Clone(ctx context.Context, snapID runtime.SnapshotID, spec runtime.SandboxSpec) (runtime.SandboxID, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	p.mu.Lock()
	snap := p.snaps[snapID]
	p.mu.Unlock()
	if snap == nil {
		return "", ErrSnapshotNotFound
	}
	if err := validateBootSpec(spec, false); err != nil {
		return "", err
	}
	id, err := newSandboxID()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(p.opts.StateDir, string(id))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	cow := filepath.Join(dir, "rootfs.ext4")
	// Fresh MicroVM from the snapshot disk and the clone's own TAP, not a memory restore.
	if err := CopyRootFS(snap.disk, cow); err != nil {
		return "", err
	}
	vm := &vm{
		id:        id,
		spec:      cloneSpec(spec),
		dir:       dir,
		apiSock:   filepath.Join(dir, "fc.sock"),
		vsockSock: filepath.Join(dir, "vsock.sock"),
		cowPath:   cow,
		cid:       p.allocCID(),
	}
	stop, err := p.start(ctx, vm.apiSock, vm.vsockSock)
	if err != nil {
		return "", err
	}
	vm.stop = stop
	if err := p.boot(ctx, vm, cow); err != nil {
		stop()
		return "", err
	}
	p.mu.Lock()
	p.vms[id] = vm
	p.mu.Unlock()
	p.transport.Set(id, vm.vsockSock)
	if err := p.waitReady(ctx, id); err != nil {
		_ = p.Destroy(context.Background(), id)
		return "", err
	}
	return id, nil
}

func (p *Provider) Destroy(ctx context.Context, id runtime.SandboxID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	vm := p.vms[id]
	p.mu.Unlock()
	if vm == nil {
		return ErrNotFound
	}
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if vm.destroyed {
		return ErrDestroyed
	}
	vm.destroyed = true
	if vm.stop != nil {
		vm.stop()
		vm.stop = nil
	}
	dir := vm.dir
	vm.dir = ""
	if dir != "" {
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
	}
	return nil
}

func (p *Provider) boot(ctx context.Context, vm *vm, cow string) error {
	if err := waitPath(ctx, vm.apiSock); err != nil {
		return err
	}
	client := NewFCClient(vm.apiSock)
	vcpus := vm.spec.VCPUs
	if vcpus <= 0 {
		vcpus = 2
	}
	mem := vm.spec.MemoryMB
	if mem <= 0 {
		mem = 1024
	}
	args, err := bootArgs(vm.spec)
	if err != nil {
		return err
	}
	if err := client.PutMachineConfig(ctx, vcpus, mem); err != nil {
		return err
	}
	if err := client.PutBootSource(ctx, vm.spec.KernelPath, args); err != nil {
		return err
	}
	if err := client.PutRootDrive(ctx, cow); err != nil {
		return err
	}
	if err := client.PutNetwork(ctx, vm.spec.NetDevice); err != nil {
		return err
	}
	if err := client.PutVsock(ctx, vm.cid, vm.vsockSock); err != nil {
		return err
	}
	return client.InstanceStart(ctx)
}

func (p *Provider) start(ctx context.Context, apiSock, vsockSock string) (func(), error) {
	if p.opts.StartVM != nil {
		return p.opts.StartVM(ctx, apiSock, vsockSock)
	}
	return p.defaultStart(ctx, apiSock)
}

func (p *Provider) defaultStart(ctx context.Context, apiSock string) (func(), error) {
	cmd := exec.Command(p.opts.FirecrackerBin, "--api-sock", apiSock)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	stop := func() {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		<-done
	}
	go func() {
		select {
		case <-ctx.Done():
			stop()
		case <-done:
		}
	}()
	return stop, nil
}

func (p *Provider) waitReady(ctx context.Context, id runtime.SandboxID) error {
	deadline := time.Now().Add(3 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		if err := ctx.Err(); err != nil {
			return err
		}
		conn, err := p.transport.Dial(ctx, id, runtime.GuestAgentPort)
		if err != nil {
			last = err
			time.Sleep(20 * time.Millisecond)
			continue
		}
		var pong runtime.PingResult
		err = runtime.Call(ctx, conn, "ready", runtime.MethodPing, nil, &pong)
		_ = conn.Close()
		if err == nil && pong.Pong {
			return nil
		}
		last = err
		time.Sleep(20 * time.Millisecond)
	}
	if last == nil {
		last = errors.New("firecracker: guest agent did not become ready")
	}
	return last
}

func (p *Provider) callGuest(ctx context.Context, id runtime.SandboxID, reqID, method string, params, out any) error {
	if _, err := p.usable(id); err != nil {
		return err
	}
	conn, err := p.transport.Dial(ctx, id, runtime.GuestAgentPort)
	if err != nil {
		return err
	}
	defer conn.Close()
	return runtime.Call(ctx, conn, reqID, method, params, out)
}

func (p *Provider) usable(id runtime.SandboxID) (*vm, error) {
	vm, err := p.lookup(id)
	if err != nil {
		return nil, err
	}
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if vm.destroyed {
		return nil, ErrDestroyed
	}
	if vm.paused {
		return nil, ErrPaused
	}
	return vm, nil
}

func (p *Provider) lookup(id runtime.SandboxID) (*vm, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	vm := p.vms[id]
	if vm == nil {
		return nil, ErrNotFound
	}
	return vm, nil
}

func (p *Provider) guestEnv(id runtime.SandboxID, work string, reqEnv map[string]string) (map[string]string, string, error) {
	vm, err := p.usable(id)
	if err != nil {
		return nil, "", err
	}
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if work == "" {
		work = vm.spec.WorkDir
	}
	env := map[string]string{}
	for k, v := range vm.spec.Env {
		env[k] = v
	}
	for k, v := range reqEnv {
		env[k] = v
	}
	return env, work, nil
}

func (p *Provider) allocCID() uint32 {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.nextCID < 3 {
		p.nextCID = 3
	}
	cid := p.nextCID
	p.nextCID++
	return cid
}

func validateBootSpec(spec runtime.SandboxSpec, needRootfs bool) error {
	if spec.KernelPath == "" {
		return errors.New("firecracker: kernel_path is required")
	}
	if _, err := os.Stat(spec.KernelPath); err != nil {
		return err
	}
	if needRootfs {
		if spec.RootFSPath == "" {
			return errors.New("firecracker: rootfs_path is required")
		}
		if _, err := os.Stat(spec.RootFSPath); err != nil {
			return err
		}
	}
	if spec.NetDevice == nil || spec.NetDevice.TapName == "" || spec.NetDevice.GuestMAC == "" || spec.NetDevice.GuestIP == "" || spec.NetDevice.HostIP == "" {
		return errors.New("firecracker: TAP net device is required")
	}
	return nil
}

func bootArgs(spec runtime.SandboxSpec) (string, error) {
	guestIP, mask, err := ipAndMask(spec.NetDevice.GuestIP)
	if err != nil {
		return "", fmt.Errorf("guest ip: %w", err)
	}
	hostIP, _, err := ipAndMask(spec.NetDevice.HostIP)
	if err != nil {
		return "", fmt.Errorf("host ip: %w", err)
	}
	args := fmt.Sprintf("console=ttyS0 reboot=k panic=1 pci=off ip=%s::%s:%s::eth0:off init=/sbin/pce-init", guestIP, hostIP, mask)
	if len(spec.WrappedCmd) > 0 {
		// Command argv only. Credential env stays on the host and is not placed on the kernel command line.
		args += " pce.wrapped=" + base64.RawStdEncoding.EncodeToString([]byte(strings.Join(spec.WrappedCmd, "\x00")))
	}
	return args, nil
}

func ipAndMask(cidr string) (string, string, error) {
	if strings.Contains(cidr, "/") {
		ip, network, err := net.ParseCIDR(cidr)
		if err != nil {
			return "", "", err
		}
		return ip.String(), net.IP(network.Mask).String(), nil
	}
	ip := net.ParseIP(cidr)
	if ip == nil {
		return "", "", fmt.Errorf("invalid address %q", cidr)
	}
	return ip.String(), "255.255.255.252", nil
}

func waitPath(ctx context.Context, path string) error {
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("firecracker: socket %s did not appear", path)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(15 * time.Millisecond):
		}
	}
}

func tryInjectCA(image string, pem []byte) {
	if len(pem) == 0 || !isExt4(image) {
		return
	}
	if _, err := exec.LookPath("debugfs"); err != nil {
		return
	}
	tmp, err := os.CreateTemp("", "pce-ca-*.pem")
	if err != nil {
		return
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(pem); err != nil {
		tmp.Close()
		return
	}
	tmp.Close()
	_ = exec.Command("debugfs", "-w", "-R", "write "+tmp.Name()+" /etc/ssl/certs/pce-root.pem", image).Run()
}

func cloneSpec(in runtime.SandboxSpec) runtime.SandboxSpec {
	out := in
	if in.Env != nil {
		out.Env = map[string]string{}
		for k, v := range in.Env {
			out.Env[k] = v
		}
	}
	if in.WrappedCmd != nil {
		out.WrappedCmd = append([]string(nil), in.WrappedCmd...)
	}
	if in.ExposePorts != nil {
		out.ExposePorts = append([]int(nil), in.ExposePorts...)
	}
	if in.CACertPEM != nil {
		out.CACertPEM = append([]byte(nil), in.CACertPEM...)
	}
	if in.NetDevice != nil {
		nd := *in.NetDevice
		out.NetDevice = &nd
	}
	return out
}

func newSandboxID() (runtime.SandboxID, error) {
	id, err := randHex("sb-")
	return runtime.SandboxID(id), err
}

func newSnapshotID() (runtime.SnapshotID, error) {
	id, err := randHex("snap-")
	return runtime.SnapshotID(id), err
}

func randHex(prefix string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

func encodeB64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

func decodeB64(s string) ([]byte, error) {
	if s == "" {
		return []byte{}, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

type remotePTY struct {
	p       *Provider
	sandbox runtime.SandboxID
	id      string
}

func (s *remotePTY) ID() string { return s.id }

func (s *remotePTY) Read(buf []byte) (int, error) {
	var out runtime.PTYDataResult
	if err := s.p.callGuest(context.Background(), s.sandbox, "pty-read", runtime.MethodPTYWrite, runtime.PTYWriteParams{
		PTYID: s.id, WaitMs: 200,
	}, &out); err != nil {
		return 0, err
	}
	data, err := decodeB64(out.DataB64)
	if err != nil {
		return 0, err
	}
	if len(data) == 0 {
		return 0, nil
	}
	return copy(buf, data), nil
}

func (s *remotePTY) Write(buf []byte) (int, error) {
	var out runtime.PTYDataResult
	if err := s.p.callGuest(context.Background(), s.sandbox, "pty-write", runtime.MethodPTYWrite, runtime.PTYWriteParams{
		PTYID: s.id, DataB64: encodeB64(buf), WaitMs: 20,
	}, &out); err != nil {
		return 0, err
	}
	return len(buf), nil
}

func (s *remotePTY) Resize(rows, cols uint16) error {
	var out runtime.OKResult
	return s.p.callGuest(context.Background(), s.sandbox, "pty-resize", runtime.MethodPTYResize, runtime.PTYResizeParams{
		PTYID: s.id, Rows: rows, Cols: cols,
	}, &out)
}

func (s *remotePTY) Close() error {
	var out runtime.OKResult
	return s.p.callGuest(context.Background(), s.sandbox, "pty-close", runtime.MethodPTYClose, runtime.PTYCloseParams{PTYID: s.id}, &out)
}
