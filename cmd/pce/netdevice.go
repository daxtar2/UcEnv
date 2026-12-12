package main

import (
	"context"

	"github.com/pentest-control-env/pce/internal/adapter/mcp"
	"github.com/pentest-control-env/pce/internal/runtime"
)

// attachNetDevice asks the Linux enforcer for a TAP before a Firecracker Create.
// A nil enforcer leaves the spec unchanged. The returned function releases the device.
func attachNetDevice(ctx context.Context, host *mcp.Host, sandboxID string, spec *runtime.SandboxSpec) (func(), error) {
	noop := func() {}
	if host == nil || host.Enforcer == nil || spec == nil {
		return noop, nil
	}
	cfg := host.Net
	cfg.SandboxID = sandboxID
	dev, err := host.Enforcer.Setup(ctx, cfg)
	if err != nil {
		return nil, err
	}
	spec.NetDevice = dev
	return func() {
		_ = host.Enforcer.Teardown(context.Background(), sandboxID)
	}, nil
}
