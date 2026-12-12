//go:build darwin

package vz

import (
	"context"

	"github.com/pentest-control-env/pce/internal/runtime"
)

// Provider is the v0.2 Apple Virtualization.framework placeholder.
// It implements RuntimeProvider so the tree compiles, and every call returns ErrNotImplemented.
type Provider struct{}

func New() *Provider { return &Provider{} }

func (p *Provider) Name() string { return "vz" }

func (p *Provider) Create(ctx context.Context, spec runtime.SandboxSpec) (runtime.SandboxID, error) {
	return "", runtime.ErrNotImplemented
}

func (p *Provider) Exec(ctx context.Context, id runtime.SandboxID, req runtime.ExecReq) (*runtime.ExecResult, error) {
	return nil, runtime.ErrNotImplemented
}

func (p *Provider) OpenPTY(ctx context.Context, id runtime.SandboxID, opts runtime.PTYOpts) (runtime.PTYSession, error) {
	return nil, runtime.ErrNotImplemented
}

func (p *Provider) ReadFile(ctx context.Context, id runtime.SandboxID, path string, maxBytes int64) ([]byte, error) {
	return nil, runtime.ErrNotImplemented
}

func (p *Provider) WriteFile(ctx context.Context, id runtime.SandboxID, path string, data []byte, perm uint32) error {
	return runtime.ErrNotImplemented
}

func (p *Provider) ListDir(ctx context.Context, id runtime.SandboxID, path string) ([]runtime.FileInfo, error) {
	return nil, runtime.ErrNotImplemented
}

func (p *Provider) Pause(ctx context.Context, id runtime.SandboxID) error {
	return runtime.ErrNotImplemented
}

func (p *Provider) Resume(ctx context.Context, id runtime.SandboxID) error {
	return runtime.ErrNotImplemented
}

func (p *Provider) Checkpoint(ctx context.Context, id runtime.SandboxID, label string) (runtime.SnapshotID, error) {
	return "", runtime.ErrNotImplemented
}

func (p *Provider) Rollback(ctx context.Context, id runtime.SandboxID, snap runtime.SnapshotID) error {
	return runtime.ErrNotImplemented
}

func (p *Provider) Clone(ctx context.Context, snap runtime.SnapshotID, spec runtime.SandboxSpec) (runtime.SandboxID, error) {
	return "", runtime.ErrNotImplemented
}

func (p *Provider) Destroy(ctx context.Context, id runtime.SandboxID) error {
	return runtime.ErrNotImplemented
}

var _ runtime.RuntimeProvider = (*Provider)(nil)
