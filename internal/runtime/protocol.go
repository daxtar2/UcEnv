package runtime

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
)

const (
	// MaxFrameBytes is the 16MB cap on a length-prefixed frame.
	MaxFrameBytes = 16 * 1024 * 1024

	MethodExec       = "exec"
	MethodPTYOpen    = "pty_open"
	MethodPTYWrite   = "pty_write"
	MethodPTYResize  = "pty_resize"
	MethodPTYClose   = "pty_close"
	MethodFSRead     = "fs_read"
	MethodFSWrite    = "fs_write"
	MethodFSList     = "fs_list"
	MethodTCPForward = "tcp_forward"
	MethodPing       = "ping"

	// GuestAgentPort is the vsock port pce-agentd listens on.
	GuestAgentPort uint32 = 5000
)

// Request is one host-to-guest JSON-RPC frame.
type Request struct {
	ID     string          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

// Response is one guest-to-host JSON-RPC frame.
// Error is always present so a success frame matches the contract's "error":"".
type Response struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Result any    `json:"result,omitempty"`
	Error  string `json:"error"`
}

// ExecParams is the exec method payload.
type ExecParams struct {
	Command    string            `json:"command"`
	Args       []string          `json:"args,omitempty"`
	WorkDir    string            `json:"work_dir,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
	TimeoutMs  int64             `json:"timeout_ms,omitempty"`
	MaxOutByte int64             `json:"max_out_byte,omitempty"`
}

// ExecOutput is the exec method result.
type ExecOutput struct {
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Truncated  bool   `json:"truncated"`
	DurationMs int64  `json:"duration_ms"`
	TimedOut   bool   `json:"timed_out"`
}

// PTYOpenParams opens a guest PTY.
type PTYOpenParams struct {
	Command string   `json:"command,omitempty"`
	Args    []string `json:"args,omitempty"`
	WorkDir string   `json:"work_dir,omitempty"`
	Rows    uint16   `json:"rows,omitempty"`
	Cols    uint16   `json:"cols,omitempty"`
}

// PTYOpenResult identifies the new session.
type PTYOpenResult struct {
	PTYID string `json:"pty_id"`
}

// PTYWriteParams writes to a PTY and collects output for WaitMs.
// DataB64 is standard base64 so the frame stays valid JSON.
type PTYWriteParams struct {
	PTYID   string `json:"pty_id"`
	DataB64 string `json:"data_b64,omitempty"`
	WaitMs  int64  `json:"wait_ms,omitempty"`
}

// PTYDataResult is output collected from a PTY.
type PTYDataResult struct {
	DataB64 string `json:"data_b64,omitempty"`
}

// PTYResizeParams changes the guest window size.
type PTYResizeParams struct {
	PTYID string `json:"pty_id"`
	Rows  uint16 `json:"rows"`
	Cols  uint16 `json:"cols"`
}

// PTYCloseParams closes a guest PTY and its process group.
type PTYCloseParams struct {
	PTYID string `json:"pty_id"`
}

// OKResult is a generic success body.
type OKResult struct {
	OK bool `json:"ok"`
}

// FSReadParams reads a guest file.
type FSReadParams struct {
	Path     string `json:"path"`
	WorkDir  string `json:"work_dir,omitempty"`
	MaxBytes int64  `json:"max_bytes,omitempty"`
}

// FSReadResult carries file bytes as standard base64.
type FSReadResult struct {
	DataB64   string `json:"data_b64"`
	Truncated bool   `json:"truncated,omitempty"`
}

// FSWriteParams writes a guest file.
type FSWriteParams struct {
	Path    string `json:"path"`
	WorkDir string `json:"work_dir,omitempty"`
	DataB64 string `json:"data_b64"`
	Perm    uint32 `json:"perm,omitempty"`
}

// FSListParams lists a guest directory.
type FSListParams struct {
	Path    string `json:"path"`
	WorkDir string `json:"work_dir,omitempty"`
}

// FSListResult is the directory listing.
type FSListResult struct {
	Entries []FileInfo `json:"entries"`
}

// TCPForwardParams exchanges bytes with a TCP connection inside the guest.
// The same ID reuses the dialed connection. Port is the guest-local port (for example 8787).
type TCPForwardParams struct {
	ID      string `json:"id,omitempty"`
	Port    int    `json:"port,omitempty"`
	DataB64 string `json:"data_b64,omitempty"`
	WaitMs  int64  `json:"wait_ms,omitempty"`
	Close   bool   `json:"close,omitempty"`
}

// TCPForwardResult is the bytes read from the guest TCP connection.
type TCPForwardResult struct {
	ID      string `json:"id"`
	DataB64 string `json:"data_b64,omitempty"`
	EOF     bool   `json:"eof,omitempty"`
}

// PingResult is the ping method body.
type PingResult struct {
	Pong bool `json:"pong"`
}

// WriteFrame writes a 4-byte big-endian length prefix and payload.
func WriteFrame(w io.Writer, payload []byte) error {
	if len(payload) == 0 {
		return errors.New("protocol: empty frame")
	}
	if len(payload) > MaxFrameBytes {
		return fmt.Errorf("protocol: frame too large: %d", len(payload))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// ReadFrame reads one length-prefixed frame.
// A declared length above MaxFrameBytes is rejected before the body is read.
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 {
		return nil, errors.New("protocol: empty frame")
	}
	if n > MaxFrameBytes {
		return nil, fmt.Errorf("protocol: frame too large: %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// WriteJSON frames one JSON value.
func WriteJSON(w io.Writer, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return WriteFrame(w, payload)
}

// ReadJSON reads one frame and decodes it.
func ReadJSON(r io.Reader, v any) error {
	payload, err := ReadFrame(r)
	if err != nil {
		return err
	}
	return json.Unmarshal(payload, v)
}

// Call sends one request and decodes a successful result into out (which may be nil).
func Call(ctx context.Context, conn net.Conn, id, method string, params any, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	var raw json.RawMessage
	if params != nil {
		encoded, err := json.Marshal(params)
		if err != nil {
			return err
		}
		raw = encoded
	}
	if err := WriteJSON(conn, Request{ID: id, Method: method, Params: raw}); err != nil {
		return err
	}
	var resp Response
	resp.Result = out
	if err := ReadJSON(conn, &resp); err != nil {
		return err
	}
	if resp.ID != id {
		return fmt.Errorf("protocol: response id %q does not match %q", resp.ID, id)
	}
	if !resp.OK {
		if resp.Error == "" {
			return errors.New("protocol: remote error")
		}
		return errors.New(resp.Error)
	}
	return nil
}

// Serve reads requests from conn until EOF and writes one response per request.
func Serve(ctx context.Context, conn net.Conn, handle func(context.Context, Request) (any, error)) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		payload, err := ReadFrame(conn)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil
			}
			return err
		}
		var req Request
		if err := json.Unmarshal(payload, &req); err != nil {
			_ = WriteJSON(conn, Response{OK: false, Error: "invalid request json"})
			continue
		}
		result, callErr := handle(ctx, req)
		resp := Response{ID: req.ID, OK: callErr == nil, Result: result}
		if callErr != nil {
			resp.Error = callErr.Error()
			resp.Result = nil
		}
		if err := WriteJSON(conn, resp); err != nil {
			return err
		}
	}
}

// DecodeParams unmarshals request params into out.
// A missing params object decodes as an empty object.
func DecodeParams(raw json.RawMessage, out any) error {
	if len(raw) == 0 || string(raw) == "null" {
		raw = []byte("{}")
	}
	return json.Unmarshal(raw, out)
}
