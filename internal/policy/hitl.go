package policy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/pentest-control-env/pce/internal/runtime"
)

var (
	ErrNotPending  = errors.New("hitl: request is not pending")
	ErrBadDecision = errors.New("hitl: decision is not permitted")
	ErrFailClosed  = errors.New("hitl: fail closed")
)

// SandboxControl is the runtime surface HITL is allowed to touch.
type SandboxControl interface {
	Pause(ctx context.Context, id runtime.SandboxID) error
	Checkpoint(ctx context.Context, id runtime.SandboxID, label string) (runtime.SnapshotID, error)
	Resume(ctx context.Context, id runtime.SandboxID) error
	Rollback(ctx context.Context, id runtime.SandboxID, snap runtime.SnapshotID) error
	Destroy(ctx context.Context, id runtime.SandboxID) error
}

// Input is an L2 approval request before it is stored.
type Input struct {
	EngagementID string
	SessionID    string
	SandboxID    string
	Kind         string
	RuleID       string
	Reason       string
	Summary      string
	Payload      any
	RecentSteps  []string
}

// Service is the HITL state machine. Timeout and notifier errors fail closed.
type Service struct {
	Runtime   SandboxControl
	Notifiers []HITLNotifier
	OnTimeout HITLDecision
	Timeout   time.Duration
	Scrub     func(string) string
	Now       func() time.Time

	mu      sync.Mutex
	pending map[string]*waiter
}

type waiter struct {
	req ApprovalRequest
	ch  chan HITLDecision
}

// NewService validates on_timeout. "allow" is rejected.
func NewService(rt SandboxControl, onTimeout string, timeout time.Duration) (*Service, error) {
	decision, err := ParseOnTimeout(onTimeout)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 300 * time.Second
	}
	return &Service{
		Runtime:   rt,
		OnTimeout: decision,
		Timeout:   timeout,
		pending:   map[string]*waiter{},
	}, nil
}

// ParseOnTimeout accepts only reject, reject_rollback, and abort.
func ParseOnTimeout(v string) (HITLDecision, error) {
	if v == "" {
		return HITLReject, nil
	}
	switch HITLDecision(v) {
	case HITLReject, HITLRejectRollback, HITLAbort:
		return HITLDecision(v), nil
	default:
		return "", fmt.Errorf("%w: on_timeout %q", ErrBadDecision, v)
	}
}

// Request pauses, checkpoints, notifies, and blocks until a decision or timeout.
// Pause always finishes before Checkpoint, and both finish before the wait.
func (s *Service) Request(ctx context.Context, in Input) (HITLDecision, error) {
	if s.Runtime == nil {
		return s.OnTimeout, fmt.Errorf("%w: runtime is nil", ErrFailClosed)
	}
	id := runtime.SandboxID(in.SandboxID)
	if err := s.Runtime.Pause(ctx, id); err != nil {
		return s.OnTimeout, fmt.Errorf("%w: pause: %v", ErrFailClosed, err)
	}
	snap, err := s.Runtime.Checkpoint(ctx, id, "hitl-"+in.RuleID)
	if err != nil {
		_ = s.apply(ctx, id, "", s.OnTimeout)
		return s.OnTimeout, fmt.Errorf("%w: checkpoint: %v", ErrFailClosed, err)
	}
	reqID, err := newID()
	if err != nil {
		_ = s.apply(ctx, id, snap, s.OnTimeout)
		return s.OnTimeout, err
	}
	now := s.now()
	req := ApprovalRequest{
		ID:           reqID,
		EngagementID: in.EngagementID,
		SandboxID:    in.SandboxID,
		SnapshotID:   string(snap),
		Kind:         in.Kind,
		RuleID:       in.RuleID,
		Reason:       s.scrub(in.Reason),
		Summary:      s.scrub(in.Summary),
		Payload:      in.Payload,
		RecentSteps:  s.lastSteps(in.RecentSteps),
		CreatedAt:    now,
		ExpiresAt:    now.Add(s.Timeout),
	}
	w := &waiter{req: req, ch: make(chan HITLDecision, 1)}
	s.mu.Lock()
	s.pending[reqID] = w
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pending, reqID)
		s.mu.Unlock()
	}()
	for _, n := range s.Notifiers {
		if n == nil {
			continue
		}
		if err := n.Notify(ctx, req); err != nil {
			_ = s.apply(ctx, id, snap, s.OnTimeout)
			return s.OnTimeout, fmt.Errorf("%w: notify: %v", ErrFailClosed, err)
		}
	}
	var decision HITLDecision
	timer := time.NewTimer(s.Timeout)
	defer timer.Stop()
	select {
	case decision = <-w.ch:
	case <-timer.C:
		decision = s.OnTimeout
	case <-ctx.Done():
		decision = s.OnTimeout
	}
	if !allowedDecision(decision) {
		decision = s.OnTimeout
	}
	if err := s.apply(ctx, id, snap, decision); err != nil {
		return s.OnTimeout, fmt.Errorf("%w: apply %s: %v", ErrFailClosed, decision, err)
	}
	return decision, nil
}

// ListPending returns a copy of the pending approval cards.
func (s *Service) ListPending() []ApprovalRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ApprovalRequest, 0, len(s.pending))
	for _, w := range s.pending {
		out = append(out, w.req)
	}
	return out
}

// Decide unblocks a pending request. Unknown ids and "allow" are rejected.
func (s *Service) Decide(res ApprovalResolution) error {
	if !allowedDecision(res.Decision) {
		return fmt.Errorf("%w: %q", ErrBadDecision, res.Decision)
	}
	s.mu.Lock()
	w := s.pending[res.RequestID]
	s.mu.Unlock()
	if w == nil {
		return ErrNotPending
	}
	select {
	case w.ch <- res.Decision:
		return nil
	default:
		return ErrNotPending
	}
}

func (s *Service) apply(ctx context.Context, id runtime.SandboxID, snap runtime.SnapshotID, decision HITLDecision) error {
	switch decision {
	case HITLApprove, HITLReject:
		return s.Runtime.Resume(ctx, id)
	case HITLRejectRollback:
		return s.Runtime.Rollback(ctx, id, snap)
	case HITLAbort:
		return s.Runtime.Destroy(ctx, id)
	default:
		return s.Runtime.Resume(ctx, id)
	}
}

func (s *Service) lastSteps(steps []string) []string {
	if len(steps) > 3 {
		steps = steps[len(steps)-3:]
	}
	out := make([]string, len(steps))
	for i, step := range steps {
		out[i] = s.scrub(step)
	}
	return out
}

func (s *Service) scrub(v string) string {
	if s.Scrub == nil {
		return v
	}
	return s.Scrub(v)
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func allowedDecision(d HITLDecision) bool {
	switch d {
	case HITLApprove, HITLReject, HITLRejectRollback, HITLAbort:
		return true
	default:
		return false
	}
}

func newID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "hitl-" + hex.EncodeToString(b[:]), nil
}
