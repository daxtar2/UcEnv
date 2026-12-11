//go:build darwin

package network

import (
	"context"

	"github.com/pentest-control-env/pce/internal/runtime"
)

// DarwinEnforcer is the v0.2 socketpair placeholder. It does not implement a network stack.
type DarwinEnforcer struct{}

var _ NetworkEnforcer = DarwinEnforcer{}

// Setup reports that the Darwin enforcer is not implemented.
func (DarwinEnforcer) Setup(ctx context.Context, cfg SandboxNetConfig) (*runtime.NetDeviceSpec, error) {
	return nil, runtime.ErrNotImplemented
}

// Teardown reports that the Darwin enforcer is not implemented.
func (DarwinEnforcer) Teardown(ctx context.Context, sandboxID string) error {
	return runtime.ErrNotImplemented
}
