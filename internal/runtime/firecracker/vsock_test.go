//go:build linux

package firecracker

import (
	"bufio"
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pentest-control-env/pce/internal/runtime"
)

func TestVsockHandshake(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "vsock.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			return
		}
		got <- line
		if _, err := conn.Write([]byte("OK 1073741824\n")); err != nil {
			return
		}
		buf := make([]byte, 4)
		_, _ = conn.Read(buf)
	}()

	tr := &VsockTransport{}
	id := runtime.SandboxID("sb-test")
	tr.Set(id, sock)
	conn, err := tr.Dial(context.Background(), id, runtime.GuestAgentPort)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	line := <-got
	if line != "CONNECT 5000\n" {
		t.Fatalf("handshake request %q", line)
	}
}

func TestVsockHandshakeRejectsMissingOK(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "vsock.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 64)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte("ERR denied\n"))
	}()
	tr := &VsockTransport{}
	id := runtime.SandboxID("sb-bad")
	tr.Set(id, sock)
	_, err = tr.Dial(context.Background(), id, 5000)
	if err == nil || !strings.Contains(err.Error(), "handshake") {
		t.Fatalf("err %v", err)
	}
}
