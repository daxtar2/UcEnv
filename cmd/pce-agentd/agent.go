package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"

	"github.com/pentest-control-env/pce/internal/runtime"
)

type agent struct {
	mu   sync.Mutex
	ptys map[string]*ptySession
	tcp  map[string]net.Conn
}

func newAgent() *agent {
	return &agent{
		ptys: map[string]*ptySession{},
		tcp:  map[string]net.Conn{},
	}
}

func (a *agent) handle(ctx context.Context, req runtime.Request) (any, error) {
	switch req.Method {
	case runtime.MethodPing:
		return runtime.PingResult{Pong: true}, nil
	case runtime.MethodExec:
		var p runtime.ExecParams
		if err := runtime.DecodeParams(req.Params, &p); err != nil {
			return nil, err
		}
		return runExec(ctx, p)
	case runtime.MethodPTYOpen:
		var p runtime.PTYOpenParams
		if err := runtime.DecodeParams(req.Params, &p); err != nil {
			return nil, err
		}
		return a.openPTY(p)
	case runtime.MethodPTYWrite:
		var p runtime.PTYWriteParams
		if err := runtime.DecodeParams(req.Params, &p); err != nil {
			return nil, err
		}
		return a.writePTY(p)
	case runtime.MethodPTYResize:
		var p runtime.PTYResizeParams
		if err := runtime.DecodeParams(req.Params, &p); err != nil {
			return nil, err
		}
		return a.resizePTY(p)
	case runtime.MethodPTYClose:
		var p runtime.PTYCloseParams
		if err := runtime.DecodeParams(req.Params, &p); err != nil {
			return nil, err
		}
		return a.closePTY(p)
	case runtime.MethodFSRead:
		var p runtime.FSReadParams
		if err := runtime.DecodeParams(req.Params, &p); err != nil {
			return nil, err
		}
		return readGuestFile(p)
	case runtime.MethodFSWrite:
		var p runtime.FSWriteParams
		if err := runtime.DecodeParams(req.Params, &p); err != nil {
			return nil, err
		}
		return writeGuestFile(p)
	case runtime.MethodFSList:
		var p runtime.FSListParams
		if err := runtime.DecodeParams(req.Params, &p); err != nil {
			return nil, err
		}
		return listGuestDir(p)
	case runtime.MethodTCPForward:
		var p runtime.TCPForwardParams
		if err := runtime.DecodeParams(req.Params, &p); err != nil {
			return nil, err
		}
		return a.tcpForward(p)
	default:
		return nil, fmt.Errorf("unknown method %q", req.Method)
	}
}

func readGuestFile(p runtime.FSReadParams) (*runtime.FSReadResult, error) {
	path, err := guestPath(p.WorkDir, p.Path)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, fmt.Errorf("%s: is a directory", path)
	}
	max := p.MaxBytes
	var data []byte
	truncated := false
	if max > 0 && st.Size() > max {
		data = make([]byte, max)
		if _, err := io.ReadFull(f, data); err != nil {
			return nil, err
		}
		truncated = true
	} else {
		data, err = io.ReadAll(f)
		if err != nil {
			return nil, err
		}
	}
	return &runtime.FSReadResult{DataB64: base64.StdEncoding.EncodeToString(data), Truncated: truncated}, nil
}

func writeGuestFile(p runtime.FSWriteParams) (*runtime.OKResult, error) {
	path, err := guestPath(p.WorkDir, p.Path)
	if err != nil {
		return nil, err
	}
	data, err := base64.StdEncoding.DecodeString(p.DataB64)
	if err != nil {
		return nil, fmt.Errorf("data_b64: %w", err)
	}
	perm := os.FileMode(p.Perm & 0o777)
	if perm == 0 {
		perm = 0o644
	}
	if err := os.WriteFile(path, data, perm); err != nil {
		return nil, err
	}
	return &runtime.OKResult{OK: true}, nil
}

func listGuestDir(p runtime.FSListParams) (*runtime.FSListResult, error) {
	path, err := guestPath(p.WorkDir, p.Path)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	out := make([]runtime.FileInfo, 0, len(entries))
	for _, ent := range entries {
		info, err := ent.Info()
		if err != nil {
			return nil, err
		}
		mode := info.Mode()
		size := info.Size()
		if mode.IsDir() {
			size = 0
		}
		out = append(out, runtime.FileInfo{
			Name:  ent.Name(),
			Size:  size,
			IsDir: mode.IsDir(),
			Mode:  mode.String(),
		})
	}
	return &runtime.FSListResult{Entries: out}, nil
}

func guestPath(work, path string) (string, error) {
	if path == "" {
		return "", errors.New("path is required")
	}
	if filepath.IsAbs(path) {
		return filepath.Clean(path), nil
	}
	if work == "" {
		work = "/"
	}
	return filepath.Clean(filepath.Join(work, path)), nil
}

func (a *agent) tcpForward(p runtime.TCPForwardParams) (*runtime.TCPForwardResult, error) {
	conn, id, err := a.tcpConn(p)
	if err != nil {
		return nil, err
	}
	if p.DataB64 != "" {
		data, err := base64.StdEncoding.DecodeString(p.DataB64)
		if err != nil {
			return nil, err
		}
		if _, err := conn.Write(data); err != nil {
			return nil, err
		}
	}
	if p.WaitMs < 0 {
		return &runtime.TCPForwardResult{ID: id}, nil
	}
	wait := p.WaitMs
	if wait <= 0 {
		wait = 50
	}
	_ = conn.SetReadDeadline(deadlineFromMs(wait))
	buf := make([]byte, 32*1024)
	n, readErr := conn.Read(buf)
	eof := errors.Is(readErr, io.EOF)
	if readErr != nil && !eof && !isTimeout(readErr) {
		return nil, readErr
	}
	if p.Close || eof {
		a.dropTCP(id)
	}
	return &runtime.TCPForwardResult{
		ID:      id,
		DataB64: base64.StdEncoding.EncodeToString(buf[:n]),
		EOF:     eof,
	}, nil
}

func (a *agent) tcpConn(p runtime.TCPForwardParams) (net.Conn, string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.tcp == nil {
		a.tcp = map[string]net.Conn{}
	}
	id := p.ID
	if id != "" {
		if conn := a.tcp[id]; conn != nil {
			return conn, id, nil
		}
	}
	if p.Port < 1 || p.Port > 65535 {
		return nil, "", fmt.Errorf("tcp_forward: invalid port %d", p.Port)
	}
	if id == "" {
		next, err := newToken("tcp-")
		if err != nil {
			return nil, "", err
		}
		id = next
	}
	dialed, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p.Port))
	if err != nil {
		return nil, "", err
	}
	a.tcp[id] = dialed
	return dialed, id, nil
}

func (a *agent) dropTCP(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if conn := a.tcp[id]; conn != nil {
		_ = conn.Close()
		delete(a.tcp, id)
	}
}

func newToken(prefix string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}
