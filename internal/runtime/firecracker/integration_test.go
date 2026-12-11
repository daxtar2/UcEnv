//go:build linux && integration

package firecracker

import (
	"context"
	"os"
	"os/exec"
	"testing"

	"github.com/pentest-control-env/pce/internal/runtime"
)

// TestKVMLifecycle is the real MicroVM path. It is compiled with -tags integration
// and skips unless /dev/kvm, firecracker, and image paths are all present.
func TestKVMLifecycle(t *testing.T) {
	if _, err := os.Stat("/dev/kvm"); err != nil {
		t.Skip("no /dev/kvm")
	}
	if _, err := exec.LookPath("firecracker"); err != nil {
		t.Skip("firecracker not installed")
	}
	kernel := os.Getenv("PCE_TEST_KERNEL")
	rootfs := os.Getenv("PCE_TEST_ROOTFS")
	if kernel == "" || rootfs == "" {
		t.Skip("set PCE_TEST_KERNEL and PCE_TEST_ROOTFS")
	}
	p, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id, err := p.Create(ctx, runtime.SandboxSpec{
		KernelPath: kernel,
		RootFSPath: rootfs,
		NetDevice: &runtime.NetDeviceSpec{
			TapName:  os.Getenv("PCE_TEST_TAP"),
			GuestIP:  "172.16.10.2/30",
			HostIP:   "172.16.10.1/30",
			GuestMAC: "06:00:ac:00:00:01",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Destroy(context.Background(), id)
	if _, err := p.Exec(ctx, id, runtime.ExecReq{Command: "true"}); err != nil {
		t.Fatal(err)
	}
}
