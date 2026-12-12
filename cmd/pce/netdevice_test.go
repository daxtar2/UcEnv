package main

import (
	"context"
	"testing"

	"github.com/pentest-control-env/pce/internal/adapter/mcp"
	"github.com/pentest-control-env/pce/internal/network"
	"github.com/pentest-control-env/pce/internal/runtime"
)

type fakeEnforcer struct {
	setups int
	tears  int
	lastID string
}

func (f *fakeEnforcer) Setup(ctx context.Context, cfg network.SandboxNetConfig) (*runtime.NetDeviceSpec, error) {
	f.setups++
	f.lastID = cfg.SandboxID
	return &runtime.NetDeviceSpec{
		TapName:  "tap-test",
		NetNS:    "pce-test",
		GuestMAC: "02:00:00:00:00:01",
		GuestIP:  "172.16.0.2/30",
		HostIP:   "172.16.0.1/30",
	}, nil
}

func (f *fakeEnforcer) Teardown(ctx context.Context, sandboxID string) error {
	f.tears++
	f.lastID = sandboxID
	return nil
}

func TestAttachNetDeviceFillsAndTearsDown(t *testing.T) {
	enf := &fakeEnforcer{}
	host := &mcp.Host{Enforcer: enf, Net: network.SandboxNetConfig{ProxyPort: 18888}}
	spec := runtime.SandboxSpec{}
	teardown, err := attachNetDevice(context.Background(), host, "wrap", &spec)
	if err != nil {
		t.Fatal(err)
	}
	if enf.setups != 1 || spec.NetDevice == nil || spec.NetDevice.TapName != "tap-test" || spec.NetDevice.GuestIP == "" {
		t.Fatalf("setup %d device %+v", enf.setups, spec.NetDevice)
	}
	teardown()
	if enf.tears != 1 || enf.lastID != "wrap" {
		t.Fatalf("teardown %d id %s", enf.tears, enf.lastID)
	}
	bare := runtime.SandboxSpec{}
	teardown, err = attachNetDevice(context.Background(), &mcp.Host{}, "replay-base", &bare)
	if err != nil {
		t.Fatal(err)
	}
	teardown()
	if bare.NetDevice != nil {
		t.Fatal("nil enforcer changed the spec")
	}
}
