//go:build linux

package network

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"

	"github.com/pentest-control-env/pce/internal/runtime"
)

// LinuxEnforcer allocates a NetNS and TAP and installs nftables with a default DROP.
type LinuxEnforcer struct {
	mu   sync.Mutex
	next int
	// Run executes ip/nft. Nil uses the system binaries.
	Run func(ctx context.Context, name string, args []string, stdin string) error
}

var _ NetworkEnforcer = (*LinuxEnforcer)(nil)

// Setup creates the namespace, TAP, and nftables rules for one sandbox.
func (e *LinuxEnforcer) Setup(ctx context.Context, cfg SandboxNetConfig) (*runtime.NetDeviceSpec, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dev, err := e.allocate(cfg)
	if err != nil {
		return nil, err
	}
	rules, err := RenderNFT(cfg, dev)
	if err != nil {
		return nil, err
	}
	run := e.Run
	if run == nil {
		run = defaultRun
	}
	ns := dev.NetNS
	tap := dev.TapName
	hostIP := strings.TrimSuffix(dev.HostIP, "")
	steps := []struct {
		name  string
		args  []string
		stdin string
	}{
		{"ip", []string{"netns", "add", ns}, ""},
		{"ip", []string{"link", "add", tap, "type", "tuntap", "mode", "tap"}, ""},
		{"ip", []string{"link", "set", tap, "netns", ns}, ""},
		{"ip", []string{"netns", "exec", ns, "ip", "addr", "add", hostIP, "dev", tap}, ""},
		{"ip", []string{"netns", "exec", ns, "ip", "link", "set", tap, "up"}, ""},
		{"ip", []string{"netns", "exec", ns, "nft", "-f", "-"}, rules},
	}
	for _, step := range steps {
		if err := run(ctx, step.name, step.args, step.stdin); err != nil {
			_ = e.teardown(ctx, ns, run)
			return nil, err
		}
	}
	return dev, nil
}

// Teardown deletes the sandbox netns, which removes its TAP.
func (e *LinuxEnforcer) Teardown(ctx context.Context, sandboxID string) error {
	run := e.Run
	if run == nil {
		run = defaultRun
	}
	return e.teardown(ctx, netnsName(sandboxID), run)
}

func (e *LinuxEnforcer) teardown(ctx context.Context, ns string, run func(context.Context, string, []string, string) error) error {
	return run(ctx, "ip", []string{"netns", "del", ns}, "")
}

func (e *LinuxEnforcer) allocate(cfg SandboxNetConfig) (*runtime.NetDeviceSpec, error) {
	e.mu.Lock()
	e.next++
	n := e.next
	e.mu.Unlock()
	if n > 4095 {
		return nil, fmt.Errorf("enforcer: address pool exhausted")
	}
	// 172.16.<hi>.<lo>/30 pairs. lo = (slot%64)*4, host = lo+1, guest = lo+2.
	slot := n
	hi := slot / 64
	lo := (slot % 64) * 4
	host := net.IPv4(172, 16, byte(hi), byte(lo+1)).String()
	guest := net.IPv4(172, 16, byte(hi), byte(lo+2)).String()
	port := cfg.ProxyPort
	if port == 0 {
		port = 18888
	}
	return &runtime.NetDeviceSpec{
		TapName:   fmt.Sprintf("tap-pce%02x", n),
		NetNS:     netnsName(cfg.SandboxID),
		HostIP:    host + "/30",
		GuestIP:   guest + "/30",
		GuestMAC:  fmt.Sprintf("02:fc:00:00:%02x:%02x", byte(hi), byte(lo+2)),
		ProxyAddr: fmt.Sprintf("http://%s:%d", host, port),
	}, nil
}

func netnsName(id string) string {
	var b strings.Builder
	b.WriteString("pce-")
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	if b.Len() == 4 {
		b.WriteString("0")
	}
	return b.String()
}

// RenderNFT returns the nftables script for a sandbox. Default policy is drop.
func RenderNFT(cfg SandboxNetConfig, dev *runtime.NetDeviceSpec) (string, error) {
	if dev == nil || dev.TapName == "" {
		return "", fmt.Errorf("enforcer: tap name is required")
	}
	tport := cfg.TransparentPort
	if tport == 0 {
		tport = cfg.ProxyPort
	}
	if tport == 0 {
		tport = 18889
	}
	table := "pce_" + strings.TrimPrefix(dev.NetNS, "pce-")
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", table)
	fmt.Fprintf(&b, "  chain prerouting {\n")
	fmt.Fprintf(&b, "    type nat hook prerouting priority dstnat; policy accept;\n")
	fmt.Fprintf(&b, "    iifname %q tcp dport { 80, 443 } redirect to :%d\n", dev.TapName, tport)
	fmt.Fprintf(&b, "  }\n")
	proxyPort := cfg.ProxyPort
	if proxyPort == 0 {
		proxyPort = 18888
	}
	fmt.Fprintf(&b, "  chain input {\n")
	fmt.Fprintf(&b, "    type filter hook input priority 0; policy drop;\n")
	fmt.Fprintf(&b, "    iifname %q ct state established,related accept\n", dev.TapName)
	fmt.Fprintf(&b, "    iifname %q tcp dport { %s } accept\n", dev.TapName, nftPorts(proxyPort, tport))
	fmt.Fprintf(&b, "    iifname %q ip daddr 169.254.169.254 drop\n", dev.TapName)
	fmt.Fprintf(&b, "    iifname %q ip daddr 169.254.0.0/16 drop\n", dev.TapName)
	fmt.Fprintf(&b, "    iifname %q ip daddr 127.0.0.0/8 drop\n", dev.TapName)
	fmt.Fprintf(&b, "    iifname %q ip6 daddr fe80::/10 drop\n", dev.TapName)
	fmt.Fprintf(&b, "    iifname %q ip6 daddr ::1 drop\n", dev.TapName)
	fmt.Fprintf(&b, "    iifname %q drop\n", dev.TapName)
	fmt.Fprintf(&b, "  }\n")
	fmt.Fprintf(&b, "  chain forward {\n")
	fmt.Fprintf(&b, "    type filter hook forward priority 0; policy drop;\n")
	writeCIDRRules(&b, dev.TapName, cfg.TargetDenyCIDRs, "drop")
	writeCIDRRules(&b, dev.TapName, cfg.TargetAllowCIDRs, "limit")
	fmt.Fprintf(&b, "    iifname %q drop\n", dev.TapName)
	fmt.Fprintf(&b, "  }\n")
	fmt.Fprintf(&b, "}\n")
	return b.String(), nil
}

func nftPorts(a, b int) string {
	if a == b || b == 0 {
		return strconv.Itoa(a)
	}
	if a == 0 {
		return strconv.Itoa(b)
	}
	return strconv.Itoa(a) + ", " + strconv.Itoa(b)
}

func writeCIDRRules(b *strings.Builder, tap string, cidrs []string, action string) {
	for _, cidr := range cidrs {
		family, ok := cidrFamily(cidr)
		if !ok {
			continue
		}
		match := "ip daddr"
		if family == "ip6" {
			match = "ip6 daddr"
		}
		if action == "drop" {
			fmt.Fprintf(b, "    iifname %q %s %s drop\n", tap, match, cidr)
			continue
		}
		proto := "tcp, udp, icmp"
		if family == "ip6" {
			proto = "tcp, udp, icmpv6"
		}
		fmt.Fprintf(b, "    iifname %q meta l4proto { %s } %s %s limit rate 20/second accept\n", tap, proto, match, cidr)
	}
}

func cidrFamily(cidr string) (string, bool) {
	ip, _, err := net.ParseCIDR(cidr)
	if err != nil {
		ip = net.ParseIP(strings.TrimSpace(cidr))
		if ip == nil {
			return "", false
		}
	}
	if ip.To4() != nil {
		return "ip", true
	}
	return "ip6", true
}

func defaultRun(ctx context.Context, name string, args []string, stdin string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
