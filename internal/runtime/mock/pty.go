package mock

import (
	"bytes"
	"context"
	"io"
	"sync"

	"github.com/pentest-control-env/pce/internal/runtime"
)

type ptySession struct {
	id        string
	p         *Provider
	sandboxID runtime.SandboxID
	workDir   string
	rows      uint16
	cols      uint16

	mu      sync.Mutex
	cond    *sync.Cond
	pending []byte
	output  bytes.Buffer
	closed  bool
}

func newPTY(p *Provider, id runtime.SandboxID, ptyID, work string, rows, cols uint16) *ptySession {
	s := &ptySession{
		id:        ptyID,
		p:         p,
		sandboxID: id,
		workDir:   work,
		rows:      rows,
		cols:      cols,
	}
	s.cond = sync.NewCond(&s.mu)
	return s
}

func (s *ptySession) ID() string { return s.id }

func (s *ptySession) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.output.Len() == 0 {
		if s.closed {
			return 0, io.EOF
		}
		s.cond.Wait()
	}
	return s.output.Read(p)
}

func (s *ptySession) Write(p []byte) (int, error) {
	if len(p) == 0 {
		s.mu.Lock()
		closed := s.closed
		s.mu.Unlock()
		if closed {
			return 0, ErrPTYClosed
		}
		return 0, nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, ErrPTYClosed
	}
	s.pending = append(s.pending, p...)
	var lines []string
	for {
		i := bytes.IndexByte(s.pending, '\n')
		if i < 0 {
			break
		}
		lines = append(lines, string(s.pending[:i]))
		s.pending = append([]byte(nil), s.pending[i+1:]...)
	}
	work := s.workDir
	s.mu.Unlock()

	var produced []byte
	for _, line := range lines {
		out, err := s.execLine(work, line)
		if len(out) > 0 {
			produced = append(produced, out...)
		}
		if err != nil {
			s.push(produced)
			return len(p), err
		}
	}
	s.push(produced)
	return len(p), nil
}

func (s *ptySession) execLine(work, line string) ([]byte, error) {
	argv, err := splitArgs(line)
	if err != nil {
		return []byte("sh: " + err.Error() + "\n"), nil
	}
	if len(argv) == 0 {
		return nil, nil
	}
	res, err := s.p.Exec(context.Background(), s.sandboxID, runtime.ExecReq{
		Command: argv[0],
		Args:    argv[1:],
		WorkDir: work,
	})
	if err != nil {
		return nil, err
	}
	return []byte(res.Stdout + res.Stderr), nil
}

func (s *ptySession) push(data []byte) {
	if len(data) == 0 {
		return
	}
	s.mu.Lock()
	if !s.closed {
		_, _ = s.output.Write(data)
		s.cond.Broadcast()
	}
	s.mu.Unlock()
}

func (s *ptySession) Resize(rows, cols uint16) error {
	if rows == 0 || cols == 0 {
		return errPTYSize
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrPTYClosed
	}
	s.rows = rows
	s.cols = cols
	return nil
}

func (s *ptySession) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrPTYClosed
	}
	s.closed = true
	s.cond.Broadcast()
	s.mu.Unlock()
	s.p.detachPTY(s.sandboxID, s.id)
	return nil
}

func (s *ptySession) forceClose() {
	s.mu.Lock()
	s.closed = true
	s.cond.Broadcast()
	s.mu.Unlock()
}
