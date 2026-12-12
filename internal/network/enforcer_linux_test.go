//go:build linux

package network

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/pentest-control-env/pce/internal/runtime"
)

func TestRenderNFTDefaultDrop(t *testing.T) {
	dev := &runtime.NetDeviceSpec{TapName: "tap-pce01", NetNS: "pce-sb1"}
	script, err := RenderNFT(SandboxNetConfig{
		SandboxID:        "sb-1",
		ProxyPort:        18888,
		TransparentPort:  18889,
		TargetAllowCIDRs: []string{"10.20.30.0/24", "2001:db8:1::/48"},
		TargetDenyCIDRs:  []string{"10.20.30.10/32", "2001:db8::/32"},
	}, dev)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"policy drop",
		"169.254.169.254 drop",
		"169.254.0.0/16 drop",
		"127.0.0.0/8 drop",
		"fe80::/10 drop",
		"::1 drop",
		"10.20.30.10/32 drop",
		"ip daddr 10.20.30.0/24 limit rate 20/second accept",
		`redirect to :18889`,
		`iifname "tap-pce01" drop`,
		"tcp dport { 18888, 18889 } accept",
		"ip6 daddr 2001:db8::/32 drop",
		"ip6 daddr 2001:db8:1::/48 limit rate 20/second accept",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("missing %q in\n%s", want, script)
		}
	}
	input := script[strings.Index(script, "chain input"):strings.Index(script, "chain forward")]
	forward := script[strings.Index(script, "chain forward"):]
	if strings.Contains(input, "10.20.30.0/24") || strings.Contains(input, "2001:db8") {
		t.Fatalf("allow and deny CIDRs belong on forward, not input:\n%s", input)
	}
	if !strings.Contains(forward, "ip daddr 10.20.30.10/32 drop") || !strings.Contains(forward, "ip6 daddr 2001:db8::/32 drop") {
		t.Fatalf("forward missing family-specific deny:\n%s", forward)
	}
	if strings.Contains(script, "ip daddr 2001:db8") {
		t.Fatalf("ipv6 cidr rendered as ip daddr:\n%s", script)
	}
}

func TestLinuxEnforcerSetupRecordsCommands(t *testing.T) {
	var mu sync.Mutex
	var cmds []string
	var nft string
	e := &LinuxEnforcer{Run: func(ctx context.Context, name string, args []string, stdin string) error {
		mu.Lock()
		defer mu.Unlock()
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		if strings.Contains(strings.Join(args, " "), "nft") {
			nft = stdin
		}
		return nil
	}}
	dev, err := e.Setup(context.Background(), SandboxNetConfig{
		SandboxID:        "sb-1",
		ProxyPort:        18888,
		TransparentPort:  18889,
		TargetAllowCIDRs: []string{"10.20.30.0/24"},
		TargetDenyCIDRs:  []string{"169.254.169.254/32"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if dev.TapName == "" || dev.NetNS == "" || dev.GuestIP == "" || dev.HostIP == "" {
		t.Fatalf("device %+v", dev)
	}
	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "ip netns add "+dev.NetNS) || !strings.Contains(joined, "type tuntap mode tap") {
		t.Fatalf("commands\n%s", joined)
	}
	if !strings.Contains(nft, "policy drop") || !strings.Contains(nft, "169.254.169.254") {
		t.Fatalf("nft script\n%s", nft)
	}
	if err := e.Teardown(context.Background(), "sb-1"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(strings.Join(cmds, "\n"), "ip netns del "+dev.NetNS) {
		t.Fatalf("teardown commands\n%s", strings.Join(cmds, "\n"))
	}
}

func TestLinuxEnforcerAllocateUnique(t *testing.T) {
	e := &LinuxEnforcer{Run: func(ctx context.Context, name string, args []string, stdin string) error { return nil }}
	var wg sync.WaitGroup
	devs := make([]*runtime.NetDeviceSpec, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			dev, err := e.Setup(context.Background(), SandboxNetConfig{SandboxID: "sb", ProxyPort: 1, TransparentPort: 2})
			if err != nil {
				t.Errorf("setup %v", err)
				return
			}
			devs[i] = dev
		}(i)
	}
	wg.Wait()
	seen := map[string]struct{}{}
	for _, dev := range devs {
		if dev == nil {
			t.Fatal("missing device")
		}
		if _, ok := seen[dev.HostIP]; ok {
			t.Fatalf("duplicate host ip %s", dev.HostIP)
		}
		seen[dev.HostIP] = struct{}{}
	}
}
