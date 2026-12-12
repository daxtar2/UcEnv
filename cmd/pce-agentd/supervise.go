package main

import (
	"context"
	"encoding/base64"
	"errors"
	"os/exec"
	"strings"
	"syscall"
)

func supervise(ctx context.Context, argv []string) (func(), error) {
	if len(argv) == 0 || argv[0] == "" {
		return func() {}, nil
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	stop := func() {
		if cmd.Process != nil {
			killProcessGroup(cmd.Process.Pid)
		}
		<-done
	}
	go func() {
		select {
		case <-ctx.Done():
			stop()
		case <-done:
		}
	}()
	return stop, nil
}

func parseWrappedCmdline(cmdline string) ([]string, error) {
	for _, field := range strings.Fields(cmdline) {
		const key = "pce.wrapped="
		if !strings.HasPrefix(field, key) {
			continue
		}
		raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(field, key))
		if err != nil {
			return nil, err
		}
		if len(raw) == 0 {
			return nil, errors.New("empty pce.wrapped command")
		}
		parts := strings.Split(string(raw), "\x00")
		out := make([]string, 0, len(parts))
		for _, part := range parts {
			if part != "" {
				out = append(out, part)
			}
		}
		if len(out) == 0 {
			return nil, errors.New("empty pce.wrapped command")
		}
		return out, nil
	}
	return nil, nil
}

func encodeWrapped(argv []string) string {
	return base64.RawStdEncoding.EncodeToString([]byte(strings.Join(argv, "\x00")))
}

func splitArgs(s string) ([]string, error) {
	var args []string
	var b strings.Builder
	var quote rune
	quoted := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0 && rune(c) == quote:
			quote = 0
			quoted = true
		case quote == 0 && (c == '\'' || c == '"'):
			quote = rune(c)
			quoted = true
		case quote == 0 && (c == ' ' || c == '\t'):
			if b.Len() > 0 || quoted {
				args = append(args, b.String())
				b.Reset()
				quoted = false
			}
		default:
			b.WriteByte(c)
		}
	}
	if quote != 0 {
		return nil, errors.New("unterminated quote")
	}
	if b.Len() > 0 || quoted {
		args = append(args, b.String())
	}
	return args, nil
}
