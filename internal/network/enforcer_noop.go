package network

import (
	"context"

	"github.com/pentest-control-env/pce/internal/runtime"
)

// NoopEnforcer is the in-memory enforcer used by tests and the mock runtime.
// It does not create devices or change host firewall state.
type NoopEnforcer struct{}

var _ NetworkEnforcer = NoopEnforcer{}

// Setup returns a synthetic device and does not touch the host network.
func (NoopEnforcer) Setup(ctx context.Context, cfg SandboxNetConfig) (*runtime.NetDeviceSpec, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	port := cfg.ProxyPort
	if port == 0 {
		port = 18888
	}
	return &runtime.NetDeviceSpec{
		TapName:   "noop-" + cfg.SandboxID,
		NetNS:     "noop",
		HostIP:    "172.16.0.1/30",
		GuestIP:   "172.16.0.2/30",
		GuestMAC:  "02:fc:00:00:00:02",
		ProxyAddr: "http://172.16.0.1:" + itoa(port),
	}, nil
}

// Teardown is a no-op.
func (NoopEnforcer) Teardown(ctx context.Context, sandboxID string) error {
	return ctx.Err()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
