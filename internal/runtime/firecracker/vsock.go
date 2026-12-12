//go:build linux

package firecracker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/pentest-control-env/pce/internal/runtime"
)

// VsockTransport is the host side of the Firecracker virtio-vsock Unix socket.
type VsockTransport struct {
	mu    sync.Mutex
	socks map[runtime.SandboxID]string
}

var _ runtime.ControlTransport = (*VsockTransport)(nil)

// Set records the vsock UDS path for a sandbox.
func (t *VsockTransport) Set(id runtime.SandboxID, udsPath string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.socks == nil {
		t.socks = map[runtime.SandboxID]string{}
	}
	t.socks[id] = udsPath
}

// Dial connects to the sandbox vsock UDS and performs the CONNECT handshake.
func (t *VsockTransport) Dial(ctx context.Context, id runtime.SandboxID, guestPort uint32) (net.Conn, error) {
	t.mu.Lock()
	path := t.socks[id]
	t.mu.Unlock()
	if path == "" {
		return nil, fmt.Errorf("firecracker: no vsock socket for %s", id)
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	if err := Handshake(conn, guestPort); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// Handshake sends "CONNECT <port>\n" and requires a reply line beginning with "OK ".
func Handshake(conn net.Conn, port uint32) error {
	if _, err := fmt.Fprintf(conn, "CONNECT %d\n", port); err != nil {
		return err
	}
	line, err := readHandshakeLine(conn)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "OK ") {
		return fmt.Errorf("vsock handshake failed: %q", strings.TrimRight(line, "\r\n"))
	}
	return nil
}

func readHandshakeLine(conn net.Conn) (string, error) {
	var b strings.Builder
	buf := make([]byte, 1)
	for b.Len() < 128 {
		if _, err := conn.Read(buf); err != nil {
			return "", err
		}
		b.WriteByte(buf[0])
		if buf[0] == '\n' {
			return b.String(), nil
		}
	}
	return "", errors.New("vsock handshake line too long")
}
