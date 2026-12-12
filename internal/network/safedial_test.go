package network

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
)

func TestSafeDialBlocksMetadataAndLoopback(t *testing.T) {
	for _, ip := range []string{"169.254.169.254", "127.0.0.1", "fe80::1", "10.1.2.3"} {
		t.Run(ip, func(t *testing.T) {
			dialed := false
			d := &SafeDialer{
				TargetAllow: []string{"example.com:80"},
				Channel:     "target",
				Lookup: func(ctx context.Context, host string) ([]net.IP, error) {
					return []net.IP{net.ParseIP(ip)}, nil
				},
				DialTCP: func(ctx context.Context, network, addr string) (net.Conn, error) {
					dialed = true
					return nil, errors.New("should not dial")
				},
			}
			_, err := d.SafeDialContext(context.Background(), "tcp", "example.com:80")
			if !errors.Is(err, ErrDialBlocked) {
				t.Fatalf("err %v", err)
			}
			if dialed {
				t.Fatal("dialed a blocked address")
			}
			if !strings.Contains(err.Error(), ip) && ip != "fe80::1" {
				t.Fatalf("error %v does not name the address", err)
			}
		})
	}
}

func TestSafeDialRejectsMixedAnswers(t *testing.T) {
	var dialed string
	d := &SafeDialer{
		TargetAllow: []string{"example.com:443"},
		Channel:     "target",
		Lookup: func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("203.0.113.10"), net.ParseIP("169.254.169.254")}, nil
		},
		DialTCP: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed = addr
			return nil, errors.New("nope")
		},
	}
	_, err := d.SafeDialContext(context.Background(), "tcp", "example.com:443")
	if !errors.Is(err, ErrDialBlocked) || dialed != "" {
		t.Fatalf("err %v dialed %q", err, dialed)
	}
}

func TestSafeDialUsesCheckedIP(t *testing.T) {
	var dialed string
	d := &SafeDialer{
		TargetAllow: []string{"example.com:80", "10.20.30.0/24"},
		Channel:     "target",
		Lookup: func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("203.0.113.10")}, nil
		},
		DialTCP: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed = addr
			c1, c2 := net.Pipe()
			c2.Close()
			return c1, nil
		},
	}
	conn, err := d.SafeDialContext(context.Background(), "tcp", "example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if dialed != "203.0.113.10:80" {
		t.Fatalf("dialed %q", dialed)
	}
	_, err = d.SafeDialContext(context.Background(), "tcp", "evil.example:80")
	if !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("evil host %v", err)
	}
	dialed = ""
	conn, err = d.SafeDialContext(context.Background(), "tcp", "10.20.30.9:22")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if dialed != "10.20.30.9:22" {
		t.Fatalf("cidr dial %q", dialed)
	}
}

func TestSafeDialAllowsLoopbackOnlyWhenExplicit(t *testing.T) {
	lookup := func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	d := &SafeDialer{TargetAllow: []string{"example.com:80"}, Channel: "target", Lookup: lookup}
	if _, err := d.SafeDialContext(context.Background(), "tcp", "example.com:80"); !errors.Is(err, ErrDialBlocked) {
		t.Fatalf("default loopback %v", err)
	}
	d.AllowLoopbackForTesting = true
	d.DialTCP = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "127.0.0.1:80" {
			t.Errorf("addr %s", addr)
		}
		c1, c2 := net.Pipe()
		c2.Close()
		return c1, nil
	}
	conn, err := d.SafeDialContext(context.Background(), "tcp", "example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestSafeDialConcurrent(t *testing.T) {
	d := &SafeDialer{
		TargetAllow: []string{"example.com:80"},
		Channel:     "target",
		Lookup: func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("203.0.113.10")}, nil
		},
		DialTCP: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			c2.Close()
			return c1, nil
		},
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := d.SafeDialContext(context.Background(), "tcp", "example.com:80")
			if err != nil {
				t.Errorf("dial %v", err)
				return
			}
			conn.Close()
		}()
	}
	wg.Wait()
}
