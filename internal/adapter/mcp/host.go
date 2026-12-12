package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pentest-control-env/pce/internal/network"
	"github.com/pentest-control-env/pce/internal/policy"
	"github.com/pentest-control-env/pce/internal/recorder"
	"github.com/pentest-control-env/pce/internal/runtime"
)

// Host is the mode A control plane behind the nine MCP tools.
// Each session_id gets its own sandbox. Tool results and the flight recorder
// see scrubbed text. Command and PTY strings pass the command gate first.
type Host struct {
	EngagementID string
	Runtime      runtime.RuntimeProvider
	Engine       *policy.Engine
	HITL         *policy.Service
	Log          *recorder.Log
	LogPath      string
	Scrub        func(string) string
	Spec         runtime.SandboxSpec
	Proxy        *network.Proxy
	Enforcer     network.NetworkEnforcer
	Net          network.SandboxNetConfig

	mu       sync.Mutex
	sessions map[string]runtime.SandboxID
	ptyMu    sync.Mutex
	ptys     map[string]*ptyHold
	recentMu sync.Mutex
	recent   map[string][]string
	step     atomic.Int64
	traffic  atomic.Int64
}

// NewHost returns a host. A nil scrubber is the identity function.
func NewHost(rt runtime.RuntimeProvider) *Host {
	return &Host{
		Runtime:  rt,
		sessions: map[string]runtime.SandboxID{},
		ptys:     map[string]*ptyHold{},
		recent:   map[string][]string{},
	}
}

// WireProxy attaches the command-side policy and recorder hooks.
func (h *Host) WireProxy(p *network.Proxy) {
	if p == nil {
		return
	}
	p.PreFlight = h.PreFlight
	p.Record = func(ctx context.Context, ex network.Exchange) {
		h.RecordExchange(ctx, ex)
	}
	h.Proxy = p
}

// Close destroys session sandboxes and PTY readers.
func (h *Host) Close() {
	h.ptyMu.Lock()
	holds := h.ptys
	h.ptys = map[string]*ptyHold{}
	h.ptyMu.Unlock()
	for _, hold := range holds {
		_ = hold.sess.Close()
	}
	if h.Runtime == nil {
		return
	}
	h.mu.Lock()
	ids := h.sessions
	h.sessions = map[string]runtime.SandboxID{}
	h.mu.Unlock()
	for session, id := range ids {
		_ = h.Runtime.Destroy(context.Background(), id)
		if h.Enforcer != nil {
			_ = h.Enforcer.Teardown(context.Background(), session)
		}
	}
}

// Checkpoint snapshots one session sandbox for Clean-Replay.
func (h *Host) Checkpoint(ctx context.Context, sessionID, label string) (runtime.SnapshotID, error) {
	id, err := h.sandbox(ctx, sessionID)
	if err != nil {
		return "", err
	}
	if label == "" {
		label = "snap"
	}
	return h.Runtime.Checkpoint(ctx, id, label)
}

// PreFlight is the network gate. Management traffic stays on the LLM allow
// list. Target L2 waits on HITL when that session already has a sandbox.
// Approve lets the request through. Anything else is HTTP 451.
func (h *Host) PreFlight(ctx context.Context, channel string, req *http.Request) error {
	if channel == networkChannelManagement {
		return nil
	}
	if h.Engine == nil {
		return &network.BlockError{RuleID: "no-engine", Reason: "policy engine is not configured"}
	}
	host, path, method := "", "", ""
	if req != nil {
		method = req.Method
		if req.URL != nil {
			host = req.URL.Hostname()
			path = req.URL.Path
		}
	}
	d := h.Engine.EvalNetwork(ctx, policy.NetworkEvalInput{
		EngagementID: h.EngagementID,
		SessionID:    sessionOrDefault(sessionHeader(req)),
		Method:       method,
		Host:         host,
		Path:         path,
	})
	if d.Action == policy.ActionAllow {
		return nil
	}
	if d.Action == policy.ActionL2PauseAsk && h.HITL != nil {
		sessionID := sessionOrDefault(sessionHeader(req))
		sandboxID := h.lookupSandbox(sessionID)
		if sandboxID != "" {
			decision, hitlErr := h.HITL.Request(ctx, policy.Input{
				EngagementID: h.EngagementID,
				SessionID:    sessionID,
				SandboxID:    string(sandboxID),
				Kind:         "network",
				RuleID:       d.RuleID,
				Reason:       d.Reason,
				Summary:      method + " " + path,
				Payload:      map[string]string{"method": method, "host": host, "path": path},
			})
			feedback := h.HITL.Feedback(string(sandboxID))
			h.append(recorder.EventHITL, sessionID, string(sandboxID), h.nextStep(), map[string]any{
				"tool": "network", "rule_id": d.RuleID, "decision": string(decision), "feedback": feedback,
			})
			if decision == policy.HITLApprove && hitlErr == nil {
				return nil
			}
			return &network.BlockError{RuleID: d.RuleID, Reason: h.blockMessage(d.RuleID, d.Reason, feedback)}
		}
	}
	return &network.BlockError{RuleID: d.RuleID, Reason: d.Reason}
}

// BindDefaultSandbox makes session "default" resolve to an existing sandbox.
// Mode B has one workload and no X-PCE-Session header, so network L2 still
// finds that sandbox and can Pause, ask, and Resume.
func (h *Host) BindDefaultSandbox(id runtime.SandboxID) {
	if h == nil || id == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sessions == nil {
		h.sessions = map[string]runtime.SandboxID{}
	}
	h.sessions["default"] = id
}

func (h *Host) lookupSandbox(sessionID string) runtime.SandboxID {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sessions[sessionOrDefault(sessionID)]
}

func (h *Host) blockMessage(ruleID, reason, feedback string) string {
	msg := policy.FormatCommandBlock(ruleID, reason)
	if strings.TrimSpace(feedback) != "" {
		msg += "Feedback: " + feedback + "\n"
	}
	return h.scrub(msg)
}

const networkChannelManagement = "management"

func sessionHeader(req *http.Request) string {
	if req == nil {
		return ""
	}
	return strings.TrimSpace(req.Header.Get("X-PCE-Session"))
}

// RecordExchange appends one proxy exchange to the hash chain.
func (h *Host) RecordExchange(ctx context.Context, ex network.Exchange) {
	if err := ctx.Err(); err != nil {
		return
	}
	kind := recorder.EventHTTP
	errText := strings.ToLower(ex.Err)
	switch {
	case strings.Contains(errText, "exfil"):
		kind = recorder.EventCredExfilBlock
	case strings.Contains(errText, "circuit") || ex.Status == http.StatusTooManyRequests:
		kind = recorder.EventHealthTrip
	case ex.Err != "" || ex.Status == http.StatusUnavailableForLegalReasons:
		kind = recorder.EventPolicyBlock
	}
	session := sessionOrDefault(ex.Session)
	url := ex.Path
	if ex.Host != "" {
		url = "http://" + ex.Host + ex.Path
	}
	n := h.traffic.Add(1)
	h.append(kind, session, "", h.nextStep(), map[string]any{
		"traffic_id": fmt.Sprintf("t-%d", n),
		"method":     ex.Method,
		"url":        url,
		"host":       ex.Host,
		"status":     ex.Status,
		"req_body":   ex.ReqBody,
		"resp_body":  ex.RespBody,
		"error":      ex.Err,
		"channel":    ex.Channel,
	})
}

// CallTool runs one MCP tool. Policy denials are successful tool results
// with policy_blocked set, so the caller sees the governance message.
func (h *Host) CallTool(ctx context.Context, name string, args json.RawMessage) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch name {
	case "sandbox_exec":
		return h.toolExec(ctx, args)
	case "sandbox_pty_open":
		return h.toolPTYOpen(ctx, args)
	case "sandbox_pty_write":
		return h.toolPTYWrite(ctx, args)
	case "sandbox_pty_close":
		return h.toolPTYClose(ctx, args)
	case "sandbox_read_file":
		return h.toolRead(ctx, args)
	case "sandbox_write_file":
		return h.toolWrite(ctx, args)
	case "sandbox_list_dir":
		return h.toolList(ctx, args)
	case "sandbox_traffic_search":
		return h.toolTrafficSearch(ctx, args)
	case "sandbox_traffic_get":
		return h.toolTrafficGet(ctx, args)
	default:
		return nil, fmt.Errorf("unknown tool %s", name)
	}
}

type execArgs struct {
	SessionID  string `json:"session_id"`
	Command    string `json:"command"`
	WorkDir    string `json:"work_dir"`
	TimeoutSec int    `json:"timeout_sec"`
}

type execResult struct {
	ExitCode      int    `json:"exit_code"`
	Stdout        string `json:"stdout"`
	Stderr        string `json:"stderr"`
	Truncated     bool   `json:"truncated"`
	PolicyBlocked bool   `json:"policy_blocked,omitempty"`
	BlockMessage  string `json:"block_message,omitempty"`
}

func (h *Host) toolExec(ctx context.Context, raw json.RawMessage) (any, error) {
	var args execArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if strings.TrimSpace(args.Command) == "" {
		return nil, fmt.Errorf("command is required")
	}
	return h.runCommand(ctx, args.SessionID, args.Command, args.WorkDir, time.Duration(args.TimeoutSec)*time.Second, "sandbox_exec")
}

func (h *Host) runCommand(ctx context.Context, sessionID, command, workDir string, timeout time.Duration, tool string) (any, error) {
	sessionID = sessionOrDefault(sessionID)
	id, err := h.sandbox(ctx, sessionID)
	if err != nil {
		return toolErr(h.scrub(err.Error())), nil
	}
	h.note(sessionID, command)
	if blocked, result := h.gate(ctx, sessionID, string(id), command, tool); blocked {
		return result, nil
	}
	req := runtime.ExecReq{Command: "/bin/sh", Args: []string{"-c", command}, WorkDir: workDir, Timeout: timeout}
	res, err := h.Runtime.Exec(ctx, id, req)
	if err != nil {
		h.append(recorder.EventCommand, sessionID, string(id), h.nextStep(), map[string]any{
			"tool": tool, "command": command, "error": err.Error(),
		})
		return toolErr(h.scrub(err.Error())), nil
	}
	if h.Engine != nil {
		h.Engine.ObserveCommand(string(id), command, res.Stdout, res.ExitCode == 0)
	}
	out := execResult{
		ExitCode:  res.ExitCode,
		Stdout:    h.scrub(res.Stdout),
		Stderr:    h.scrub(res.Stderr),
		Truncated: res.Truncated,
	}
	h.append(recorder.EventCommand, sessionID, string(id), h.nextStep(), map[string]any{
		"tool": tool, "command": command, "exit_code": out.ExitCode, "stdout": out.Stdout, "stderr": out.Stderr,
	})
	return toolOK(out), nil
}

func (h *Host) gate(ctx context.Context, sessionID, sandboxID, command, tool string) (bool, any) {
	if h.Engine == nil {
		msg := h.scrub(policy.FormatCommandBlock("no-engine", "policy engine is not configured"))
		h.append(recorder.EventPolicyBlock, sessionID, sandboxID, h.nextStep(), map[string]any{
			"tool": tool, "command": command, "rule_id": "no-engine",
		})
		return true, toolOK(execResult{PolicyBlocked: true, BlockMessage: msg})
	}
	d := h.Engine.EvalCommand(ctx, policy.CommandEvalInput{
		EngagementID: h.EngagementID,
		SessionID:    sessionID,
		SandboxID:    sandboxID,
		Command:      command,
	})
	if d.Action == policy.ActionAllow {
		return false, nil
	}
	if d.Action == policy.ActionL2PauseAsk && h.HITL != nil {
		start := time.Now()
		decision, hitlErr := h.HITL.Request(ctx, policy.Input{
			EngagementID: h.EngagementID,
			SessionID:    sessionID,
			SandboxID:    sandboxID,
			Kind:         "command",
			RuleID:       d.RuleID,
			Reason:       d.Reason,
			Summary:      command,
			Payload:      map[string]string{"command": command, "tool": tool},
			RecentSteps:  h.recentSteps(sessionID),
		})
		feedback := h.HITL.Feedback(sandboxID)
		h.append(recorder.EventHITL, sessionID, sandboxID, h.nextStep(), map[string]any{
			"tool": tool, "command": command, "rule_id": d.RuleID, "decision": string(decision),
			"feedback": feedback, "duration_ms": time.Since(start).Milliseconds(), "error": errString(hitlErr),
		})
		if decision == policy.HITLApprove && hitlErr == nil {
			return false, nil
		}
		msg := h.blockMessage(d.RuleID, d.Reason, feedback)
		h.append(recorder.EventPolicyBlock, sessionID, sandboxID, h.nextStep(), map[string]any{
			"tool": tool, "command": command, "rule_id": d.RuleID, "reason": d.Reason, "feedback": feedback,
		})
		return true, toolOK(execResult{PolicyBlocked: true, BlockMessage: msg})
	}
	kind := recorder.EventPolicyBlock
	if d.RuleID == "loop-breaker" {
		kind = recorder.EventLoopBreak
	}
	msg := h.blockMessage(d.RuleID, d.Reason, "")
	h.append(kind, sessionID, sandboxID, h.nextStep(), map[string]any{
		"tool": tool, "command": command, "rule_id": d.RuleID, "reason": d.Reason,
	})
	return true, toolOK(execResult{PolicyBlocked: true, BlockMessage: msg})
}

type ptyOpenArgs struct {
	SessionID string `json:"session_id"`
	Command   string `json:"command"`
	Rows      uint16 `json:"rows"`
	Cols      uint16 `json:"cols"`
}

func (h *Host) toolPTYOpen(ctx context.Context, raw json.RawMessage) (any, error) {
	var args ptyOpenArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	sessionID := sessionOrDefault(args.SessionID)
	id, err := h.sandbox(ctx, sessionID)
	if err != nil {
		return toolErr(h.scrub(err.Error())), nil
	}
	if strings.TrimSpace(args.Command) != "" {
		if blocked, result := h.gate(ctx, sessionID, string(id), args.Command, "sandbox_pty_open"); blocked {
			return result, nil
		}
	}
	bin, argv := splitCommand(args.Command)
	sess, err := h.Runtime.OpenPTY(ctx, id, runtime.PTYOpts{Command: bin, Args: argv, Rows: args.Rows, Cols: args.Cols})
	if err != nil {
		return toolErr(h.scrub(err.Error())), nil
	}
	hold := newPTYHold(sess, sessionID, id)
	h.ptyMu.Lock()
	h.ptys[sess.ID()] = hold
	h.ptyMu.Unlock()
	h.append(recorder.EventCommand, sessionID, string(id), h.nextStep(), map[string]any{
		"tool": "sandbox_pty_open", "command": args.Command, "pty_id": sess.ID(),
	})
	return toolOK(map[string]any{"pty_id": sess.ID()}), nil
}

type ptyWriteArgs struct {
	SessionID string `json:"session_id"`
	PTYID     string `json:"pty_id"`
	Input     string `json:"input"`
	WaitMs    int    `json:"wait_ms"`
}

func (h *Host) toolPTYWrite(ctx context.Context, raw json.RawMessage) (any, error) {
	var args ptyWriteArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if args.PTYID == "" {
		return nil, fmt.Errorf("pty_id is required")
	}
	sessionID := sessionOrDefault(args.SessionID)
	hold, err := h.pty(sessionID, args.PTYID)
	if err != nil {
		return toolErr(h.scrub(err.Error())), nil
	}
	line := strings.TrimSpace(args.Input)
	if line != "" {
		if blocked, result := h.gate(ctx, sessionID, string(hold.sandbox), line, "sandbox_pty_write"); blocked {
			return result, nil
		}
	}
	if _, err := hold.sess.Write([]byte(args.Input)); err != nil {
		return toolErr(h.scrub(err.Error())), nil
	}
	wait := time.Duration(args.WaitMs) * time.Millisecond
	if wait <= 0 {
		wait = 200 * time.Millisecond
	}
	output := h.scrub(hold.take(wait))
	h.append(recorder.EventCommand, sessionID, string(hold.sandbox), h.nextStep(), map[string]any{
		"tool": "sandbox_pty_write", "pty_id": args.PTYID, "input": args.Input, "output": output,
	})
	return toolOK(map[string]string{"output": output}), nil
}

type ptyCloseArgs struct {
	SessionID string `json:"session_id"`
	PTYID     string `json:"pty_id"`
}

func (h *Host) toolPTYClose(ctx context.Context, raw json.RawMessage) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var args ptyCloseArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if args.PTYID == "" {
		return nil, fmt.Errorf("pty_id is required")
	}
	sessionID := sessionOrDefault(args.SessionID)
	hold, err := h.takePTY(sessionID, args.PTYID)
	if err != nil {
		return toolErr(h.scrub(err.Error())), nil
	}
	err = hold.sess.Close()
	h.append(recorder.EventCommand, sessionID, string(hold.sandbox), h.nextStep(), map[string]any{
		"tool": "sandbox_pty_close", "pty_id": args.PTYID, "ok": err == nil,
	})
	if err != nil {
		return toolErr(h.scrub(err.Error())), nil
	}
	return toolOK(map[string]bool{"ok": true}), nil
}

type readArgs struct {
	SessionID string `json:"session_id"`
	Path      string `json:"path"`
	MaxBytes  int64  `json:"max_bytes"`
}

func (h *Host) toolRead(ctx context.Context, raw json.RawMessage) (any, error) {
	var args readArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if args.Path == "" {
		return nil, fmt.Errorf("path is required")
	}
	sessionID := sessionOrDefault(args.SessionID)
	id, err := h.sandbox(ctx, sessionID)
	if err != nil {
		return toolErr(h.scrub(err.Error())), nil
	}
	data, err := h.Runtime.ReadFile(ctx, id, args.Path, args.MaxBytes)
	if err != nil {
		h.append(recorder.EventCommand, sessionID, string(id), h.nextStep(), map[string]any{
			"tool": "sandbox_read_file", "path": args.Path, "error": err.Error(),
		})
		return toolErr(h.scrub(err.Error())), nil
	}
	content := h.scrub(string(data))
	h.append(recorder.EventCommand, sessionID, string(id), h.nextStep(), map[string]any{
		"tool": "sandbox_read_file", "path": args.Path, "content": content,
	})
	return toolOK(map[string]string{"content": content}), nil
}

type writeArgs struct {
	SessionID string `json:"session_id"`
	Path      string `json:"path"`
	Content   string `json:"content"`
}

func (h *Host) toolWrite(ctx context.Context, raw json.RawMessage) (any, error) {
	var args writeArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if args.Path == "" {
		return nil, fmt.Errorf("path is required")
	}
	sessionID := sessionOrDefault(args.SessionID)
	id, err := h.sandbox(ctx, sessionID)
	if err != nil {
		return toolErr(h.scrub(err.Error())), nil
	}
	if err := h.Runtime.WriteFile(ctx, id, args.Path, []byte(args.Content), 0o644); err != nil {
		return toolErr(h.scrub(err.Error())), nil
	}
	h.append(recorder.EventCommand, sessionID, string(id), h.nextStep(), map[string]any{
		"tool": "sandbox_write_file", "path": args.Path, "content": args.Content,
	})
	return toolOK(map[string]bool{"ok": true}), nil
}

type listArgs struct {
	SessionID string `json:"session_id"`
	Path      string `json:"path"`
}

func (h *Host) toolList(ctx context.Context, raw json.RawMessage) (any, error) {
	var args listArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if args.Path == "" {
		args.Path = "."
	}
	sessionID := sessionOrDefault(args.SessionID)
	id, err := h.sandbox(ctx, sessionID)
	if err != nil {
		return toolErr(h.scrub(err.Error())), nil
	}
	entries, err := h.Runtime.ListDir(ctx, id, args.Path)
	if err != nil {
		return toolErr(h.scrub(err.Error())), nil
	}
	h.append(recorder.EventCommand, sessionID, string(id), h.nextStep(), map[string]any{
		"tool": "sandbox_list_dir", "path": args.Path, "entries": entries,
	})
	return toolOK(map[string]any{"entries": entries}), nil
}

type trafficSearchArgs struct {
	SessionID    string `json:"session_id"`
	Host         string `json:"host"`
	PathContains string `json:"path_contains"`
	Status       int    `json:"status"`
	Limit        int    `json:"limit"`
}

func (h *Host) toolTrafficSearch(ctx context.Context, raw json.RawMessage) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var args trafficSearchArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if h.Log == nil {
		return toolOK(map[string]any{"entries": []recorder.TrafficRecord{}}), nil
	}
	sessionID := sessionOrDefault(args.SessionID)
	events, err := h.Log.Events()
	if err != nil {
		return nil, err
	}
	limit := args.Limit
	if limit <= 0 {
		limit = 50
	}
	var entries []recorder.TrafficRecord
	for _, ev := range events {
		if ev.Kind != recorder.EventHTTP || ev.SessionID != sessionID {
			continue
		}
		rec, ok := trafficRecord(ev)
		if !ok {
			continue
		}
		if args.Host != "" && !strings.Contains(rec.URL, args.Host) {
			continue
		}
		if args.PathContains != "" && !strings.Contains(rec.URL, args.PathContains) {
			continue
		}
		if args.Status != 0 && rec.Status != args.Status {
			continue
		}
		entries = append(entries, rec)
		if len(entries) >= limit {
			break
		}
	}
	if entries == nil {
		entries = []recorder.TrafficRecord{}
	}
	return toolOK(map[string]any{"entries": entries}), nil
}

type trafficGetArgs struct {
	SessionID string `json:"session_id"`
	TrafficID string `json:"traffic_id"`
}

func (h *Host) toolTrafficGet(ctx context.Context, raw json.RawMessage) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var args trafficGetArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if args.TrafficID == "" {
		return nil, fmt.Errorf("traffic_id is required")
	}
	if h.Log == nil {
		return toolErr("traffic log is not configured"), nil
	}
	sessionID := sessionOrDefault(args.SessionID)
	events, err := h.Log.Events()
	if err != nil {
		return nil, err
	}
	for _, ev := range events {
		if ev.Kind != recorder.EventHTTP || ev.SessionID != sessionID {
			continue
		}
		rec, ok := trafficRecord(ev)
		if ok && rec.ID == args.TrafficID {
			return toolOK(rec), nil
		}
	}
	return toolErr("traffic not found"), nil
}

func (h *Host) sandbox(ctx context.Context, sessionID string) (runtime.SandboxID, error) {
	sessionID = sessionOrDefault(sessionID)
	h.mu.Lock()
	if id, ok := h.sessions[sessionID]; ok {
		h.mu.Unlock()
		return id, nil
	}
	h.mu.Unlock()
	if h.Runtime == nil {
		return "", fmt.Errorf("runtime is not configured")
	}
	spec := h.Spec
	spec.SessionID = sessionID
	spec.EngagementID = h.EngagementID
	if h.Enforcer != nil {
		cfg := h.Net
		cfg.SandboxID = sessionID
		dev, err := h.Enforcer.Setup(ctx, cfg)
		if err != nil {
			return "", err
		}
		spec.NetDevice = dev
	}
	id, err := h.Runtime.Create(ctx, spec)
	if err != nil && h.Enforcer != nil {
		_ = h.Enforcer.Teardown(context.Background(), sessionID)
	}
	if err != nil {
		return "", err
	}
	h.mu.Lock()
	if old, ok := h.sessions[sessionID]; ok {
		h.mu.Unlock()
		_ = h.Runtime.Destroy(context.Background(), id)
		return old, nil
	}
	h.sessions[sessionID] = id
	h.mu.Unlock()
	return id, nil
}

func (h *Host) pty(sessionID, ptyID string) (*ptyHold, error) {
	h.ptyMu.Lock()
	defer h.ptyMu.Unlock()
	hold := h.ptys[ptyID]
	if hold == nil || hold.session != sessionID {
		return nil, fmt.Errorf("pty %s is not open in this session", ptyID)
	}
	return hold, nil
}

func (h *Host) takePTY(sessionID, ptyID string) (*ptyHold, error) {
	h.ptyMu.Lock()
	defer h.ptyMu.Unlock()
	hold := h.ptys[ptyID]
	if hold == nil || hold.session != sessionID {
		return nil, fmt.Errorf("pty %s is not open in this session", ptyID)
	}
	delete(h.ptys, ptyID)
	return hold, nil
}

func (h *Host) note(sessionID, command string) {
	h.recentMu.Lock()
	defer h.recentMu.Unlock()
	steps := append(h.recent[sessionID], h.scrub(command))
	if len(steps) > 8 {
		steps = steps[len(steps)-8:]
	}
	h.recent[sessionID] = steps
}

func (h *Host) recentSteps(sessionID string) []string {
	h.recentMu.Lock()
	defer h.recentMu.Unlock()
	return append([]string(nil), h.recent[sessionID]...)
}

func (h *Host) append(kind recorder.EventKind, sessionID, sandboxID, step string, data map[string]any) {
	if h.Log == nil {
		return
	}
	_, _ = h.Log.Append(recorder.RecordEvent{
		EngagementID: h.EngagementID,
		SessionID:    sessionID,
		SandboxID:    sandboxID,
		StepID:       step,
		Kind:         kind,
		Data:         data,
	})
}

func (h *Host) nextStep() string {
	return fmt.Sprintf("step-%d", h.step.Add(1))
}

func (h *Host) scrub(s string) string {
	if h.Scrub == nil || s == "" {
		return s
	}
	return h.Scrub(s)
}

func sessionOrDefault(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "default"
	}
	return s
}

func splitCommand(line string) (string, []string) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return "", nil
	}
	return fields[0], fields[1:]
}

func decodeArgs(raw json.RawMessage, out any) error {
	if len(bytes.TrimSpace(raw)) == 0 || string(raw) == "null" {
		raw = []byte("{}")
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("arguments: %w", err)
	}
	return nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func toolOK(v any) any {
	raw, err := json.Marshal(v)
	if err != nil {
		return toolErr(err.Error())
	}
	return map[string]any{
		"content":           []map[string]string{{"type": "text", "text": string(raw)}},
		"structuredContent": json.RawMessage(raw),
		"isError":           false,
	}
}

func toolErr(msg string) any {
	raw, _ := json.Marshal(map[string]string{"error": msg})
	return map[string]any{
		"content":           []map[string]string{{"type": "text", "text": string(raw)}},
		"structuredContent": json.RawMessage(raw),
		"isError":           true,
	}
}

func trafficRecord(ev recorder.RecordEvent) (recorder.TrafficRecord, bool) {
	raw, err := json.Marshal(ev.Data)
	if err != nil {
		return recorder.TrafficRecord{}, false
	}
	var data struct {
		TrafficID string `json:"traffic_id"`
		Method    string `json:"method"`
		URL       string `json:"url"`
		Status    int    `json:"status"`
		ReqBody   string `json:"req_body"`
		RespBody  string `json:"resp_body"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return recorder.TrafficRecord{}, false
	}
	id := data.TrafficID
	if id == "" {
		id = fmt.Sprintf("t-%d", ev.Seq)
	}
	return recorder.TrafficRecord{
		ID: id, Method: data.Method, URL: data.URL, Status: data.Status,
		ReqBody: data.ReqBody, RespBody: data.RespBody,
	}, true
}

type ptyHold struct {
	sess    runtime.PTYSession
	session string
	sandbox runtime.SandboxID
	mu      sync.Mutex
	buf     bytes.Buffer
}

func newPTYHold(sess runtime.PTYSession, session string, sandbox runtime.SandboxID) *ptyHold {
	hold := &ptyHold{sess: sess, session: session, sandbox: sandbox}
	go hold.read()
	return hold
}

func (p *ptyHold) read() {
	tmp := make([]byte, 4096)
	for {
		n, err := p.sess.Read(tmp)
		if n > 0 {
			p.mu.Lock()
			_, _ = p.buf.Write(tmp[:n])
			p.mu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

func (p *ptyHold) take(wait time.Duration) string {
	deadline := time.Now().Add(wait)
	for {
		p.mu.Lock()
		if p.buf.Len() > 0 {
			s := p.buf.String()
			p.buf.Reset()
			p.mu.Unlock()
			return s
		}
		p.mu.Unlock()
		if time.Now().After(deadline) {
			return ""
		}
		time.Sleep(5 * time.Millisecond)
	}
}
