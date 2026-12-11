package main

import (
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/creack/pty"
	"github.com/pentest-control-env/pce/internal/runtime"
)

type ptySession struct {
	id   string
	file *os.File
	cmd  *exec.Cmd
	mu   sync.Mutex
}

func (a *agent) openPTY(p runtime.PTYOpenParams) (*runtime.PTYOpenResult, error) {
	command := p.Command
	args := p.Args
	if command == "" {
		command = "/bin/sh"
		args = nil
	}
	cmd := exec.Command(command, args...)
	// pty.StartWithSize sets Setsid and Setctty, which makes the child a new
	// session and process-group leader. Combining that with Setpgid is rejected
	// by Linux. Close still signal-kills the group with Kill(-pid, SIGKILL).
	if p.WorkDir != "" {
		cmd.Dir = p.WorkDir
	}
	rows, cols := p.Rows, p.Cols
	if rows == 0 {
		rows = 24
	}
	if cols == 0 {
		cols = 80
	}
	file, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: rows, Cols: cols})
	if err != nil {
		return nil, err
	}
	id, err := newToken("pty-")
	if err != nil {
		killProcessGroup(cmd.Process.Pid)
		_ = file.Close()
		return nil, err
	}
	sess := &ptySession{id: id, file: file, cmd: cmd}
	a.mu.Lock()
	a.ptys[id] = sess
	a.mu.Unlock()
	go func() { _ = cmd.Wait() }()
	return &runtime.PTYOpenResult{PTYID: id}, nil
}

func (a *agent) writePTY(p runtime.PTYWriteParams) (*runtime.PTYDataResult, error) {
	sess, err := a.pty(p.PTYID)
	if err != nil {
		return nil, err
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if p.DataB64 != "" {
		data, err := base64.StdEncoding.DecodeString(p.DataB64)
		if err != nil {
			return nil, err
		}
		if _, err := sess.file.Write(data); err != nil {
			return nil, err
		}
	}
	wait := time.Duration(p.WaitMs) * time.Millisecond
	if wait <= 0 {
		wait = 50 * time.Millisecond
	}
	_ = sess.file.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 32*1024)
	n, readErr := sess.file.Read(buf)
	if readErr != nil && !isTimeout(readErr) && !errors.Is(readErr, os.ErrClosed) {
		if n == 0 {
			return nil, readErr
		}
	}
	return &runtime.PTYDataResult{DataB64: base64.StdEncoding.EncodeToString(buf[:n])}, nil
}

func (a *agent) resizePTY(p runtime.PTYResizeParams) (*runtime.OKResult, error) {
	if p.Rows == 0 || p.Cols == 0 {
		return nil, errors.New("pty resize: rows and cols must be non-zero")
	}
	sess, err := a.pty(p.PTYID)
	if err != nil {
		return nil, err
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if err := pty.Setsize(sess.file, &pty.Winsize{Rows: p.Rows, Cols: p.Cols}); err != nil {
		return nil, err
	}
	return &runtime.OKResult{OK: true}, nil
}

func (a *agent) closePTY(p runtime.PTYCloseParams) (*runtime.OKResult, error) {
	a.mu.Lock()
	sess := a.ptys[p.PTYID]
	delete(a.ptys, p.PTYID)
	a.mu.Unlock()
	if sess == nil {
		return nil, errors.New("pty not found")
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.cmd != nil && sess.cmd.Process != nil {
		killProcessGroup(sess.cmd.Process.Pid)
	}
	if sess.file != nil {
		_ = sess.file.Close()
	}
	return &runtime.OKResult{OK: true}, nil
}

func (a *agent) pty(id string) (*ptySession, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	sess := a.ptys[id]
	if sess == nil {
		return nil, errors.New("pty not found")
	}
	return sess, nil
}
