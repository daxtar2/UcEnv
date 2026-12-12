package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/pentest-control-env/pce/internal/runtime"
)

const (
	defaultExecTimeout = 60 * time.Second
	defaultMaxOut      = 256 * 1024
)

func runExec(ctx context.Context, p runtime.ExecParams) (*runtime.ExecOutput, error) {
	if p.Command == "" {
		return nil, errors.New("exec: command is required")
	}
	timeout := time.Duration(p.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = defaultExecTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.Command(p.Command, p.Args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if p.WorkDir != "" {
		cmd.Dir = p.WorkDir
	}
	cmd.Env = mergedEnv(p.Env)
	max := p.MaxOutByte
	if max <= 0 {
		max = defaultMaxOut
	}
	stdout := &capBuffer{max: int(max)}
	stderr := &capBuffer{max: int(max)}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return &runtime.ExecOutput{
			ExitCode:   127,
			Stderr:     err.Error(),
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}
	waitErr := make(chan error, 1)
	go func() {
		waitErr <- cmd.Wait()
	}()

	var timedOut bool
	select {
	case err := <-waitErr:
		return finishExec(start, stdout, stderr, err, false), nil
	case <-runCtx.Done():
		timedOut = errors.Is(runCtx.Err(), context.DeadlineExceeded)
		killProcessGroup(cmd.Process.Pid)
		err := <-waitErr
		if !timedOut {
			return nil, context.Cause(runCtx)
		}
		out := finishExec(start, stdout, stderr, err, true)
		return out, nil
	}
}

func finishExec(start time.Time, stdout, stderr *capBuffer, waitErr error, timedOut bool) *runtime.ExecOutput {
	code := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			code = exitErr.ExitCode()
		} else if !timedOut {
			code = 1
		}
	}
	if timedOut {
		code = 124
	}
	return &runtime.ExecOutput{
		ExitCode:   code,
		Stdout:     stdout.String(),
		Stderr:     stderr.String(),
		Truncated:  stdout.truncated || stderr.truncated,
		DurationMs: time.Since(start).Milliseconds(),
		TimedOut:   timedOut,
	}
}

func killProcessGroup(pid int) {
	if pid <= 0 {
		return
	}
	_ = syscall.Kill(-pid, syscall.SIGKILL)
}

func mergedEnv(extra map[string]string) []string {
	base := os.Environ()
	if len(extra) == 0 {
		return base
	}
	out := make([]string, 0, len(base)+len(extra))
	skip := map[string]struct{}{}
	for k := range extra {
		skip[k] = struct{}{}
	}
	for _, item := range base {
		key := item
		if i := indexByte(item, '='); i >= 0 {
			key = item[:i]
		}
		if _, ok := skip[key]; ok {
			continue
		}
		out = append(out, item)
	}
	for k, v := range extra {
		out = append(out, k+"="+v)
	}
	return out
}

func indexByte(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return -1
}

type capBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (c *capBuffer) Write(p []byte) (int, error) {
	if c.max <= 0 {
		c.max = defaultMaxOut
	}
	remain := c.max - c.buf.Len()
	if remain <= 0 {
		c.truncated = true
		return len(p), nil
	}
	if len(p) > remain {
		_, _ = c.buf.Write(p[:remain])
		c.truncated = true
		return len(p), nil
	}
	_, _ = c.buf.Write(p)
	return len(p), nil
}

func (c *capBuffer) String() string { return c.buf.String() }

// ReadFrom keeps cmd.Stdout from blocking when the cap is hit.
var _ io.Writer = (*capBuffer)(nil)
