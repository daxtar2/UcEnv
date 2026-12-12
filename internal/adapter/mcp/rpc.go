package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

const protocolVersion = "2024-11-05"

// Server is the JSON-RPC 2.0 MCP endpoint for mode A.
type Server struct {
	Host *Host
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

// Handle answers one JSON-RPC message. A notification returns a nil body.
func (s *Server) Handle(ctx context.Context, msg []byte) ([]byte, error) {
	if s == nil || s.Host == nil {
		return rpcFail(nil, -32603, "mcp host is not configured")
	}
	var req rpcRequest
	if err := json.Unmarshal(msg, &req); err != nil {
		return rpcFail(nil, -32700, "parse error")
	}
	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		return rpcFail(req.ID, -32600, "jsonrpc must be 2.0")
	}
	if isNotification(req) {
		return nil, nil
	}
	result, err := s.dispatch(ctx, req)
	if err != nil {
		code := -32602
		if strings.HasPrefix(err.Error(), "method not found") {
			code = -32601
		}
		return rpcFail(req.ID, code, err.Error())
	}
	return rpcOK(req.ID, result)
}

func (s *Server) dispatch(ctx context.Context, req rpcRequest) (any, error) {
	switch req.Method {
	case "initialize":
		return map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "pce", "version": "0.1.0"},
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": toolDefs()}, nil
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := decodeArgs(req.Params, &params); err != nil {
			return nil, err
		}
		if params.Name == "" {
			return nil, fmt.Errorf("tool name is required")
		}
		return s.Host.CallTool(ctx, params.Name, params.Arguments)
	default:
		return nil, fmt.Errorf("method not found: %s", req.Method)
	}
}

func isNotification(req rpcRequest) bool {
	if len(req.ID) == 0 || string(req.ID) == "null" {
		return true
	}
	switch req.Method {
	case "notifications/initialized", "initialized":
		return true
	default:
		return false
	}
}

// ServeHTTP is the Streamable HTTP endpoint. POST /mcp accepts one JSON-RPC
// message and answers with application/json, or one SSE event when the
// client asks for text/event-stream.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/mcp" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	resp, err := s.Handle(r.Context(), body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if resp == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", resp)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(resp)
}

// ServeStdio reads JSON-RPC from r until EOF. Messages may be newline-delimited
// or Content-Length framed. Responses use the same framing as the request.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	br := bufio.NewReader(r)
	var mu sync.Mutex
	write := func(payload []byte, framed bool) error {
		if payload == nil {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		if framed {
			if _, err := fmt.Fprintf(w, "Content-Length: %d\r\n\r\n", len(payload)); err != nil {
				return err
			}
			_, err := w.Write(payload)
			return err
		}
		if _, err := w.Write(payload); err != nil {
			return err
		}
		_, err := io.WriteString(w, "\n")
		return err
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, err := br.ReadString('\n')
		if err != nil {
			if err == io.EOF && strings.TrimSpace(line) == "" {
				return nil
			}
			if err == io.EOF {
				resp, herr := s.Handle(ctx, []byte(strings.TrimSpace(line)))
				if herr != nil {
					return herr
				}
				return write(resp, false)
			}
			return err
		}
		if isContentLength(line) {
			n, err := contentLength(line)
			if err != nil {
				return err
			}
			for {
				header, err := br.ReadString('\n')
				if err != nil {
					return err
				}
				if strings.TrimSpace(header) == "" {
					break
				}
				if isContentLength(header) {
					n, err = contentLength(header)
					if err != nil {
						return err
					}
				}
			}
			buf := make([]byte, n)
			if _, err := io.ReadFull(br, buf); err != nil {
				return err
			}
			resp, err := s.Handle(ctx, buf)
			if err != nil {
				return err
			}
			if err := write(resp, true); err != nil {
				return err
			}
			continue
		}
		resp, err := s.Handle(ctx, []byte(strings.TrimSpace(line)))
		if err != nil {
			return err
		}
		if err := write(resp, false); err != nil {
			return err
		}
	}
}

func isContentLength(line string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "content-length:")
}

func contentLength(line string) (int, error) {
	_, value, ok := strings.Cut(line, ":")
	if !ok {
		return 0, fmt.Errorf("missing content-length")
	}
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || n < 0 {
		return 0, fmt.Errorf("bad content-length")
	}
	return n, nil
}

func rpcOK(id json.RawMessage, result any) ([]byte, error) {
	return json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  any             `json:"result"`
	}{JSONRPC: "2.0", ID: id, Result: result})
}

func rpcFail(id json.RawMessage, code int, message string) ([]byte, error) {
	if len(id) == 0 {
		id = []byte("null")
	}
	return json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   map[string]any  `json:"error"`
	}{
		JSONRPC: "2.0",
		ID:      id,
		Error:   map[string]any{"code": code, "message": message},
	})
}

func toolDefs() []map[string]any {
	obj := func(props map[string]any, required []string) map[string]any {
		return map[string]any{
			"type":       "object",
			"properties": props,
			"required":   required,
		}
	}
	session := map[string]any{"type": "string", "description": "Worker session. Omit for the default session."}
	str := map[string]any{"type": "string"}
	num := map[string]any{"type": "integer"}
	return []map[string]any{
		{"name": "sandbox_exec", "description": "Run one command in the session sandbox, after the command gate.", "inputSchema": obj(map[string]any{"session_id": session, "command": str, "work_dir": str, "timeout_sec": num}, []string{"command"})},
		{"name": "sandbox_pty_open", "description": "Open a PTY in the session sandbox.", "inputSchema": obj(map[string]any{"session_id": session, "command": str, "rows": num, "cols": num}, []string{})},
		{"name": "sandbox_pty_write", "description": "Write to a PTY and return output produced during wait_ms.", "inputSchema": obj(map[string]any{"session_id": session, "pty_id": str, "input": str, "wait_ms": num}, []string{"pty_id", "input"})},
		{"name": "sandbox_pty_close", "description": "Close a PTY.", "inputSchema": obj(map[string]any{"session_id": session, "pty_id": str}, []string{"pty_id"})},
		{"name": "sandbox_read_file", "description": "Read a guest file. The returned text is scrubbed.", "inputSchema": obj(map[string]any{"session_id": session, "path": str, "max_bytes": num}, []string{"path"})},
		{"name": "sandbox_write_file", "description": "Write a guest file.", "inputSchema": obj(map[string]any{"session_id": session, "path": str, "content": str}, []string{"path", "content"})},
		{"name": "sandbox_list_dir", "description": "List a guest directory.", "inputSchema": obj(map[string]any{"session_id": session, "path": str}, []string{"path"})},
		{"name": "sandbox_traffic_search", "description": "Search scrubbed HTTP exchanges for this session.", "inputSchema": obj(map[string]any{"session_id": session, "host": str, "path_contains": str, "status": num, "limit": num}, []string{})},
		{"name": "sandbox_traffic_get", "description": "Fetch one scrubbed HTTP exchange.", "inputSchema": obj(map[string]any{"session_id": session, "traffic_id": str}, []string{"traffic_id"})},
	}
}
