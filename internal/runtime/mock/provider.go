package mock

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"strings"
	"sync"

	"github.com/pentest-control-env/pce/internal/runtime"
)

const caCertPath = "/etc/ssl/certs/pce-root.pem"

var (
	ErrNotFound         = errors.New("mock: sandbox not found")
	ErrSnapshotNotFound = errors.New("mock: snapshot not found")
	ErrPaused           = errors.New("mock: sandbox is paused")
	ErrNotPaused        = errors.New("mock: sandbox is not paused")
	ErrDestroyed        = errors.New("mock: sandbox is destroyed")
	ErrPTYClosed        = errors.New("mock: pty session is closed")
	errPTYSize          = errors.New("mock: pty size must be non-zero")
)

// Provider is an in-memory RuntimeProvider.
// Guest paths never touch the host filesystem.
type Provider struct {
	mu        sync.Mutex
	sandboxes map[runtime.SandboxID]*sandbox
	snaps     map[runtime.SnapshotID]*snapshot
	seq       uint64
}

type sandbox struct {
	id          runtime.SandboxID
	spec        runtime.SandboxSpec
	paused      bool
	destroyed   bool
	origin      runtime.SnapshotID
	fs          *memFS
	life        context.Context
	lifeCancel  context.CancelFunc
	pauseCtx    context.Context
	pauseCancel context.CancelFunc
	snapshotIDs []runtime.SnapshotID
	ptys        map[string]*ptySession
}

type snapshot struct {
	id        runtime.SnapshotID
	sandboxID runtime.SandboxID
	label     string
	paused    bool
	spec      runtime.SandboxSpec
	fs        *memFS
}

// SandboxState is the observable lifecycle of one mock sandbox.
type SandboxState struct {
	ID             runtime.SandboxID
	Paused         bool
	Destroyed      bool
	OriginSnapshot runtime.SnapshotID
	Spec           runtime.SandboxSpec
	Snapshots      []runtime.SnapshotID
}

// SnapshotInfo is the metadata captured by Checkpoint.
type SnapshotInfo struct {
	ID        runtime.SnapshotID
	SandboxID runtime.SandboxID
	Label     string
	Paused    bool
}

var _ runtime.RuntimeProvider = (*Provider)(nil)

// New returns an empty mock runtime.
func New() *Provider {
	return &Provider{
		sandboxes: map[runtime.SandboxID]*sandbox{},
		snaps:     map[runtime.SnapshotID]*snapshot{},
	}
}

func (p *Provider) Name() string { return "mock" }

func (p *Provider) Create(ctx context.Context, spec runtime.SandboxSpec) (runtime.SandboxID, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := validateSpec(spec); err != nil {
		return "", err
	}
	spec = normalizeSpec(spec)
	fs, err := freshFS(spec)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	sb := newSandbox(spec, fs, "")
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ensureLocked()
	sb.id = p.allocSandboxIDLocked()
	p.sandboxes[sb.id] = sb
	return sb.id, nil
}

func (p *Provider) OpenPTY(ctx context.Context, id runtime.SandboxID, opts runtime.PTYOpts) (runtime.PTYSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, cols := opts.Rows, opts.Cols
	if rows == 0 {
		rows = 24
	}
	if cols == 0 {
		cols = 80
	}
	ptyID, err := newID("pty-")
	if err != nil {
		return nil, err
	}
	var sess *ptySession
	err = p.withLive(ctx, id, func(sb *sandbox) error {
		if sb.ptys == nil {
			sb.ptys = map[string]*ptySession{}
		}
		work := effectiveWorkDir(sb.spec.WorkDir, opts.WorkDir)
		sess = newPTY(p, id, ptyID, work, rows, cols)
		sb.ptys[sess.id] = sess
		return nil
	})
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.Command) != "" {
		res, execErr := p.Exec(ctx, id, runtime.ExecReq{
			Command: opts.Command,
			Args:    opts.Args,
			WorkDir: sess.workDir,
		})
		if execErr != nil {
			_ = sess.Close()
			return nil, execErr
		}
		sess.push([]byte(res.Stdout + res.Stderr))
	}
	return sess, nil
}

func (p *Provider) ReadFile(ctx context.Context, id runtime.SandboxID, filePath string, maxBytes int64) ([]byte, error) {
	if maxBytes < 0 {
		return nil, errors.New("mock: negative maxBytes")
	}
	var data []byte
	err := p.withLive(ctx, id, func(sb *sandbox) error {
		full := resolvePath(sb.spec.WorkDir, filePath)
		b, rerr := sb.fs.readFile(full, maxBytes)
		if rerr != nil {
			return rerr
		}
		data = b
		return nil
	})
	if err != nil {
		return nil, err
	}
	return data, nil
}

func (p *Provider) WriteFile(ctx context.Context, id runtime.SandboxID, filePath string, data []byte, perm uint32) error {
	return p.withLive(ctx, id, func(sb *sandbox) error {
		full := resolvePath(sb.spec.WorkDir, filePath)
		return sb.fs.writeFile(full, data, perm)
	})
}

func (p *Provider) ListDir(ctx context.Context, id runtime.SandboxID, dirPath string) ([]runtime.FileInfo, error) {
	var info []runtime.FileInfo
	err := p.withLive(ctx, id, func(sb *sandbox) error {
		full := resolvePath(sb.spec.WorkDir, dirPath)
		listed, lerr := sb.fs.listDir(full)
		if lerr != nil {
			return lerr
		}
		info = listed
		return nil
	})
	if err != nil {
		return nil, err
	}
	return info, nil
}

func (p *Provider) Pause(ctx context.Context, id runtime.SandboxID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	sb, err := p.lookupLocked(id)
	if err != nil {
		return err
	}
	if sb.destroyed {
		return ErrDestroyed
	}
	if sb.paused {
		return ErrPaused
	}
	sb.setPausedLocked(true)
	return nil
}

func (p *Provider) Resume(ctx context.Context, id runtime.SandboxID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	sb, err := p.lookupLocked(id)
	if err != nil {
		return err
	}
	if sb.destroyed {
		return ErrDestroyed
	}
	if !sb.paused {
		return ErrNotPaused
	}
	sb.setPausedLocked(false)
	return nil
}

func (p *Provider) Checkpoint(ctx context.Context, id runtime.SandboxID, label string) (runtime.SnapshotID, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ensureLocked()
	sb, err := p.lookupLocked(id)
	if err != nil {
		return "", err
	}
	if sb.destroyed {
		return "", ErrDestroyed
	}
	snapID := p.allocSnapshotIDLocked()
	snap := &snapshot{
		id:        snapID,
		sandboxID: sb.id,
		label:     label,
		paused:    sb.paused,
		spec:      cloneSpec(sb.spec),
		fs:        sb.fs.clone(),
	}
	p.snaps[snap.id] = snap
	sb.snapshotIDs = append(sb.snapshotIDs, snap.id)
	return snap.id, nil
}

func (p *Provider) Rollback(ctx context.Context, id runtime.SandboxID, snapID runtime.SnapshotID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	sb, err := p.lookupLocked(id)
	if err != nil {
		return err
	}
	if sb.destroyed {
		return ErrDestroyed
	}
	snap, ok := p.snaps[snapID]
	if !ok {
		return ErrSnapshotNotFound
	}
	sb.fs = snap.fs.clone()
	sb.setPausedLocked(snap.paused)
	return nil
}

func (p *Provider) Clone(ctx context.Context, snapID runtime.SnapshotID, spec runtime.SandboxSpec) (runtime.SandboxID, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := validateSpec(spec); err != nil {
		return "", err
	}
	spec = normalizeSpec(spec)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ensureLocked()
	snap, ok := p.snaps[snapID]
	if !ok {
		return "", ErrSnapshotNotFound
	}
	fs := snap.fs.clone()
	if err := fs.mkdirAll(spec.WorkDir, 0o755); err != nil {
		return "", err
	}
	if len(spec.CACertPEM) > 0 {
		if err := writeCA(fs, spec.CACertPEM); err != nil {
			return "", err
		}
	}
	sb := newSandbox(spec, fs, snapID)
	sb.id = p.allocSandboxIDLocked()
	p.sandboxes[sb.id] = sb
	return sb.id, nil
}

func (p *Provider) Destroy(ctx context.Context, id runtime.SandboxID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	sb, err := p.lookupLocked(id)
	if err != nil {
		p.mu.Unlock()
		return err
	}
	if sb.destroyed {
		p.mu.Unlock()
		return ErrDestroyed
	}
	sb.destroyed = true
	sb.lifeCancel()
	sb.pauseCancel()
	sessions := sb.ptys
	sb.ptys = nil
	sb.fs = newMemFS()
	p.mu.Unlock()
	for _, sess := range sessions {
		sess.forceClose()
	}
	return nil
}

// State reports lifecycle flags and a deep copy of the sandbox spec.
func (p *Provider) State(ctx context.Context, id runtime.SandboxID) (SandboxState, error) {
	if err := ctx.Err(); err != nil {
		return SandboxState{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	sb, err := p.lookupLocked(id)
	if err != nil {
		return SandboxState{}, err
	}
	return sb.stateLocked(), nil
}

// SnapshotInfo reports metadata for a checkpoint. The snapshot filesystem is immutable.
func (p *Provider) SnapshotInfo(ctx context.Context, id runtime.SnapshotID) (SnapshotInfo, error) {
	if err := ctx.Err(); err != nil {
		return SnapshotInfo{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	snap, ok := p.snaps[id]
	if !ok {
		return SnapshotInfo{}, ErrSnapshotNotFound
	}
	return SnapshotInfo{
		ID:        snap.id,
		SandboxID: snap.sandboxID,
		Label:     snap.label,
		Paused:    snap.paused,
	}, nil
}

func (p *Provider) detachPTY(id runtime.SandboxID, ptyID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	sb, ok := p.sandboxes[id]
	if !ok || sb.ptys == nil {
		return
	}
	delete(sb.ptys, ptyID)
}

func (p *Provider) withLive(ctx context.Context, id runtime.SandboxID, fn func(*sandbox) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	sb, err := p.lookupLocked(id)
	if err != nil {
		return err
	}
	if err := sb.usableLocked(); err != nil {
		return err
	}
	return fn(sb)
}

func (p *Provider) lookupLocked(id runtime.SandboxID) (*sandbox, error) {
	sb, ok := p.sandboxes[id]
	if !ok || sb == nil {
		return nil, ErrNotFound
	}
	return sb, nil
}

func (p *Provider) ensureLocked() {
	if p.sandboxes == nil {
		p.sandboxes = map[runtime.SandboxID]*sandbox{}
	}
	if p.snaps == nil {
		p.snaps = map[runtime.SnapshotID]*snapshot{}
	}
}

func (p *Provider) allocSandboxIDLocked() runtime.SandboxID {
	for {
		sid := runtime.SandboxID(p.mintIDLocked("sb-"))
		if _, ok := p.sandboxes[sid]; !ok {
			return sid
		}
	}
}

func (p *Provider) allocSnapshotIDLocked() runtime.SnapshotID {
	for {
		sid := runtime.SnapshotID(p.mintIDLocked("snap-"))
		if _, ok := p.snaps[sid]; !ok {
			return sid
		}
	}
}

func (p *Provider) mintIDLocked(prefix string) string {
	if id, err := newID(prefix); err == nil {
		return id
	}
	p.seq++
	return fmt.Sprintf("%sfallback-%d", prefix, p.seq)
}

func (sb *sandbox) usableLocked() error {
	if sb.destroyed {
		return ErrDestroyed
	}
	if sb.paused {
		return ErrPaused
	}
	return nil
}

func (sb *sandbox) setPausedLocked(paused bool) {
	if sb.paused == paused {
		return
	}
	sb.paused = paused
	if paused {
		sb.pauseCancel()
		return
	}
	sb.pauseCtx, sb.pauseCancel = context.WithCancel(context.Background())
}

func (sb *sandbox) stateLocked() SandboxState {
	return SandboxState{
		ID:             sb.id,
		Paused:         sb.paused,
		Destroyed:      sb.destroyed,
		OriginSnapshot: sb.origin,
		Spec:           cloneSpec(sb.spec),
		Snapshots:      append([]runtime.SnapshotID(nil), sb.snapshotIDs...),
	}
}

func newSandbox(spec runtime.SandboxSpec, fs *memFS, origin runtime.SnapshotID) *sandbox {
	life, lifeCancel := context.WithCancel(context.Background())
	pauseCtx, pauseCancel := context.WithCancel(context.Background())
	return &sandbox{
		spec:        spec,
		origin:      origin,
		fs:          fs,
		life:        life,
		lifeCancel:  lifeCancel,
		pauseCtx:    pauseCtx,
		pauseCancel: pauseCancel,
		ptys:        map[string]*ptySession{},
	}
}

func freshFS(spec runtime.SandboxSpec) (*memFS, error) {
	fs := newMemFS()
	if err := fs.mkdirAll("/tmp", 0o755); err != nil {
		return nil, err
	}
	if err := fs.mkdirAll(spec.WorkDir, 0o755); err != nil {
		return nil, err
	}
	if len(spec.CACertPEM) > 0 {
		if err := writeCA(fs, spec.CACertPEM); err != nil {
			return nil, err
		}
	}
	return fs, nil
}

func writeCA(fs *memFS, pem []byte) error {
	if err := fs.mkdirAll(path.Dir(caCertPath), 0o755); err != nil {
		return err
	}
	return fs.writeFile(caCertPath, pem, 0o644)
}

func validateSpec(spec runtime.SandboxSpec) error {
	if spec.VCPUs < 0 || spec.MemoryMB < 0 {
		return errors.New("mock: negative vcpus or memory")
	}
	for _, port := range spec.ExposePorts {
		if port < 1 || port > 65535 {
			return fmt.Errorf("mock: invalid expose port %d", port)
		}
	}
	return nil
}

func normalizeSpec(in runtime.SandboxSpec) runtime.SandboxSpec {
	out := cloneSpec(in)
	if out.VCPUs == 0 {
		out.VCPUs = 2
	}
	if out.MemoryMB == 0 {
		out.MemoryMB = 1024
	}
	switch {
	case out.WorkDir == "":
		out.WorkDir = "/workspace"
	case !strings.HasPrefix(out.WorkDir, "/"):
		out.WorkDir = path.Clean("/" + out.WorkDir)
	default:
		out.WorkDir = path.Clean(out.WorkDir)
	}
	return out
}

func cloneSpec(in runtime.SandboxSpec) runtime.SandboxSpec {
	out := in
	if in.Env != nil {
		out.Env = make(map[string]string, len(in.Env))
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

func newID(prefix string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}
