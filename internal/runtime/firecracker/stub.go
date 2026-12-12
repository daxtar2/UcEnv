//go:build !linux

package firecracker

import "github.com/pentest-control-env/pce/internal/runtime"

// Provider is the non-Linux stub. New returns ErrUnsupportedPlatform.
type Provider struct{}

// New reports that the Firecracker backend is Linux-only.
func New(Options) (*Provider, error) {
	return nil, runtime.ErrUnsupportedPlatform
}

// Name returns the backend name.
func (p *Provider) Name() string { return "firecracker" }
