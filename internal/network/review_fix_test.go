package network

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestTransportIsReused(t *testing.T) {
	p := &Proxy{Target: &SafeDialer{TargetAllow: []string{"example.com"}, Channel: "target"}}
	if p.transport("target") != p.transport("target") {
		t.Fatal("target transport was recreated")
	}
	if p.transport("management") == p.transport("target") {
		t.Fatal("channels share a transport")
	}
}

func TestChannelUsesPort(t *testing.T) {
	p := &Proxy{
		Management: &SafeDialer{LLMAllow: []string{"llm.test:443"}, Channel: "management"},
		Target:     &SafeDialer{TargetAllow: []string{"llm.test:8443"}, Channel: "target"},
	}
	if p.channel("llm.test", "8443") != "target" {
		t.Fatal("non-443 port was treated as management")
	}
	if p.channel("llm.test", "443") != "management" {
		t.Fatal("443 was not management")
	}
}

func TestExplicitPrivateIPIsDialable(t *testing.T) {
	var dialed string
	d := &SafeDialer{
		TargetAllow: []string{"10.20.30.5:8080"},
		Channel:     "target",
		DialTCP: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed = addr
			c1, c2 := net.Pipe()
			c2.Close()
			return c1, nil
		},
	}
	conn, err := d.SafeDialContext(context.Background(), "tcp", "10.20.30.5:8080")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if dialed != "10.20.30.5:8080" {
		t.Fatalf("dialed %s", dialed)
	}
	if _, err := d.SafeDialContext(context.Background(), "tcp", "10.20.30.6:8080"); !errors.Is(err, ErrDialBlocked) && !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("other private ip %v", err)
	}
}

func TestCredentialPathIs451AndBadURLErrors(t *testing.T) {
	t.Setenv("PCE_FIX_TOKEN", "user-token")
	creds, err := NewStaticPlaceholderProvider([]Credential{{
		Placeholder: "{{CRED_USER_A}}", Source: "env:PCE_FIX_TOKEN",
		BindHosts: []string{"target.test"}, BindPathPrefixes: []string{"/auth"}, Channel: "target",
	}})
	if err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{Target: &SafeDialer{
		TargetAllow: []string{"target.test"}, Channel: "target", AllowLoopbackForTesting: true,
		Lookup: func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		},
	}, Creds: creds}
	srv := httptest.NewServer(proxy)
	defer srv.Close()
	proxyURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	req, err := http.NewRequest(http.MethodPost, "http://target.test/other", strings.NewReader("{{CRED_USER_A}}"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnavailableForLegalReasons || resp.Header.Get("X-PCE-Rule-ID") != "cred_path" {
		t.Fatalf("status %d rule %s", resp.StatusCode, resp.Header.Get("X-PCE-Rule-ID"))
	}
	bad, err := http.NewRequest(http.MethodGet, "http://target.test/auth?q={{CRED_USER_A}}", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PCE_FIX_TOKEN", "a\nb")
	creds2, err := NewStaticPlaceholderProvider([]Credential{{
		Placeholder: "{{CRED_USER_A}}", Source: "env:PCE_FIX_TOKEN",
		BindHosts: []string{"target.test"}, Channel: "target",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := creds2.InjectRequest(bad, nil); err == nil {
		t.Fatal("expected url.Parse failure")
	}
}

func TestConnectChecksAllowBeforeAccept(t *testing.T) {
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{
		Target: &SafeDialer{TargetAllow: []string{"ok.test"}, Channel: "target"},
		CA:     ca,
	}
	srv := httptest.NewServer(proxy)
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "CONNECT evil.test:443 HTTP/1.1\r\nHost: evil.test:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(buf[:n]), " 200 ") {
		t.Fatalf("connect accepted: %s", buf[:n])
	}
	if ca.CacheLen() != 0 {
		t.Fatal("leaf was minted for a denied host")
	}
}

func TestTunnelKeepAliveAndGunzip(t *testing.T) {
	var hits int
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Header.Get("Accept-Encoding") != "" {
			t.Errorf("accept-encoding forwarded: %q", r.Header.Get("Accept-Encoding"))
		}
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write([]byte("plain-body"))
		_ = zw.Close()
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(buf.Bytes())
	}))
	defer up.Close()
	_, port, _ := net.SplitHostPort(up.Listener.Addr().String())
	proxy := &Proxy{
		Target: &SafeDialer{
			TargetAllow: []string{"up.test"}, Channel: "target", AllowLoopbackForTesting: true,
			Lookup: func(ctx context.Context, host string) ([]net.IP, error) {
				return []net.IP{net.ParseIP("127.0.0.1")}, nil
			},
		},
		UpstreamTLS: func(string) *tls.Config { return &tls.Config{InsecureSkipVerify: true} },
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		proxy.serveTunnel(c, "up.test:"+port, context.Background())
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req := "GET / HTTP/1.1\r\nHost: up.test:" + port + "\r\nAccept-Encoding: gzip\r\n\r\n"
	if _, err := io.WriteString(conn, req+req); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var collected strings.Builder
	buf := make([]byte, 4096)
	for strings.Count(collected.String(), "HTTP/1.1 200") < 2 {
		n, err := conn.Read(buf)
		if n > 0 {
			collected.Write(buf[:n])
		}
		if err != nil {
			break
		}
	}
	body := collected.String()
	if strings.Count(body, "HTTP/1.1 200") < 1 || !strings.Contains(body, "plain-body") {
		t.Fatalf("tunnel body %q", body)
	}
	if strings.Contains(strings.ToLower(body), "transfer-encoding:") {
		t.Fatalf("transfer-encoding survived: %s", body)
	}
	if !strings.Contains(body, "Content-Length: 10") {
		t.Fatalf("content-length: %s", body)
	}
}
