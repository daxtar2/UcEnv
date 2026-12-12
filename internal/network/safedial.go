package network

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// ErrDialBlocked means a resolved address failed the post-DNS IP check.
var ErrDialBlocked = errors.New("safedial: blocked")

// ErrHostNotAllowed means the name is not on target_allow or llm_egress_allow.
var ErrHostNotAllowed = errors.New("safedial: host not allowed")

// SafeDialer checks the name, resolves DNS, rejects any forbidden answer, then
// dials one already-checked IP. It never dials the original hostname.
type SafeDialer struct {
	// TargetAllow entries are host:port, bare hosts, or CIDRs.
	TargetAllow []string
	// LLMAllow is the management/LLM name allow list (host:port or host).
	LLMAllow []string
	// TargetDeny lists extra CIDRs. Metadata, link-local, and loopback are always denied.
	TargetDeny []string
	// AllowLoopbackForTesting permits 127.0.0.0/8 and ::1/128 only when set.
	// 169.254.169.254/32 and link-local stay blocked.
	AllowLoopbackForTesting bool
	// Channel is "target", "management", or "" for either allow list.
	Channel string

	// Lookup resolves a hostname. Nil uses the system resolver.
	Lookup func(ctx context.Context, host string) ([]net.IP, error)
	// DialTCP connects to an already checked ip:port. Nil uses net.Dialer.
	DialTCP func(ctx context.Context, network, addr string) (net.Conn, error)

	mu         sync.Mutex
	allowHosts []hostAllow
	allowNets  []*net.IPNet
	denyNets   []*net.IPNet
	parsed     bool
}

type hostAllow struct {
	host string
	port string // empty means any port
}

// SafeDialContext implements the anti-rebinding dial.
func (d *SafeDialer) SafeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := d.ensure(); err != nil {
		return nil, err
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("safedial: %w", err)
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		if err := d.checkIP(ip); err != nil {
			return nil, err
		}
		if !d.nameAllowed(host, port) && !d.ipInAllowNet(ip) {
			return nil, fmt.Errorf("%w: %s", ErrHostNotAllowed, host)
		}
		return d.dialChecked(ctx, network, ip, port)
	}
	if !d.nameAllowed(host, port) {
		return nil, fmt.Errorf("%w: %s", ErrHostNotAllowed, host)
	}
	ips, err := d.lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("safedial: %s resolved to no addresses", host)
	}
	for _, ip := range ips {
		if err := d.checkIP(ip); err != nil {
			return nil, fmt.Errorf("%w: %s resolved to %s", ErrDialBlocked, host, ip)
		}
	}
	return d.dialChecked(ctx, network, ips[0], port)
}

func (d *SafeDialer) ensure() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.parsed {
		return nil
	}
	allows := d.TargetAllow
	switch d.Channel {
	case "management":
		allows = d.LLMAllow
	case "target":
		allows = d.TargetAllow
	case "":
		allows = append(append([]string{}, d.TargetAllow...), d.LLMAllow...)
	default:
		return fmt.Errorf("safedial: unknown channel %q", d.Channel)
	}
	for _, entry := range allows {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			_, n, err := net.ParseCIDR(entry)
			if err != nil {
				return fmt.Errorf("safedial: allow CIDR %q: %w", entry, err)
			}
			d.allowNets = append(d.allowNets, n)
			continue
		}
		h, p, err := splitAllow(entry)
		if err != nil {
			return err
		}
		d.allowHosts = append(d.allowHosts, hostAllow{host: h, port: p})
	}
	for _, cidr := range defaultDenyCIDRs() {
		_, n, err := net.ParseCIDR(cidr)
		if err != nil {
			return err
		}
		d.denyNets = append(d.denyNets, n)
	}
	for _, entry := range d.TargetDeny {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		_, n, err := net.ParseCIDR(entry)
		if err != nil {
			return fmt.Errorf("safedial: deny CIDR %q: %w", entry, err)
		}
		d.denyNets = append(d.denyNets, n)
	}
	d.parsed = true
	return nil
}

func splitAllow(entry string) (string, string, error) {
	if strings.Contains(entry, ":") && !strings.Contains(entry, "]") {
		// host:port. IPv6 literals are not used in the allow-name form.
		host, port, err := net.SplitHostPort(entry)
		if err != nil {
			return "", "", fmt.Errorf("safedial: allow entry %q: %w", entry, err)
		}
		return strings.ToLower(host), port, nil
	}
	return strings.ToLower(entry), "", nil
}

func (d *SafeDialer) nameAllowed(host, port string) bool {
	host = strings.ToLower(strings.Trim(host, "[]"))
	for _, a := range d.allowHosts {
		if a.host != host {
			continue
		}
		if a.port == "" || a.port == port {
			return true
		}
	}
	if ip := net.ParseIP(host); ip != nil && d.ipInAllowNet(ip) {
		return true
	}
	return false
}

func (d *SafeDialer) ipInAllowNet(ip net.IP) bool {
	ip = canonicalIP(ip)
	for _, n := range d.allowNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (d *SafeDialer) checkIP(ip net.IP) error {
	ip = canonicalIP(ip)
	if ip == nil {
		return fmt.Errorf("%w: empty address", ErrDialBlocked)
	}
	if isLoopback(ip) && d.AllowLoopbackForTesting {
		// Loopback is the only hard-block the testing flag lifts.
	} else if blocked, why := d.blocked(ip); blocked {
		return fmt.Errorf("%w: %s (%s)", ErrDialBlocked, ip, why)
	}
	if isPrivate(ip) && !d.ipInAllowNet(ip) && !d.explicitHost(ip) {
		return fmt.Errorf("%w: %s (unauthorized private network)", ErrDialBlocked, ip)
	}
	return nil
}

func (d *SafeDialer) explicitHost(ip net.IP) bool {
	for _, allow := range d.allowHosts {
		parsed := net.ParseIP(allow.host)
		if parsed != nil && canonicalIP(parsed).Equal(ip) {
			return true
		}
	}
	return false
}

func (d *SafeDialer) blocked(ip net.IP) (bool, string) {
	for _, n := range d.denyNets {
		if n.Contains(ip) {
			if isLoopback(ip) && d.AllowLoopbackForTesting {
				continue
			}
			return true, n.String()
		}
	}
	return false, ""
}

func (d *SafeDialer) lookup(ctx context.Context, host string) ([]net.IP, error) {
	if d.Lookup != nil {
		return d.Lookup(ctx, host)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.IP)
	}
	return out, nil
}

func (d *SafeDialer) dialChecked(ctx context.Context, network string, ip net.IP, port string) (net.Conn, error) {
	addr := net.JoinHostPort(canonicalIP(ip).String(), port)
	if d.DialTCP != nil {
		return d.DialTCP(ctx, network, addr)
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, addr)
}

func canonicalIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip
}

func isLoopback(ip net.IP) bool {
	return ip.IsLoopback()
}

func isPrivate(ip net.IP) bool {
	return ip.IsPrivate()
}

func defaultDenyCIDRs() []string {
	return []string{
		"169.254.169.254/32",
		"169.254.0.0/16",
		"fe80::/10",
		"127.0.0.0/8",
		"::1/128",
	}
}
