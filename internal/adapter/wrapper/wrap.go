package wrapper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pentest-control-env/pce/internal/recorder"
	"github.com/pentest-control-env/pce/internal/runtime"
)

// Forwarder moves one full HTTP request into the guest and returns the raw
// HTTP response. The production path is pce-agentd tcp_forward over vsock.
type Forwarder interface {
	Exchange(ctx context.Context, sandbox runtime.SandboxID, port int, request []byte) ([]byte, error)
}

// Options starts one wrapped workload.
type Options struct {
	Runtime      runtime.RuntimeProvider
	Spec         runtime.SandboxSpec
	Proxy        http.Handler
	ProxyListen  string
	Bind         string
	Forward      Forwarder
	Log          *recorder.Log
	EngagementID string
	Scrub        func(string) string
}

// Session is a running wrapped sandbox and its host listeners.
type Session struct {
	Sandbox runtime.SandboxID
	Expose  map[int]string

	rt        runtime.RuntimeProvider
	forward   Forwarder
	listeners []net.Listener
	httpSrv   *http.Server
	extra     io.Closer
	scrub     func(string) string
	cancel    context.CancelFunc
}

// Start creates the sandbox, reverse-proxies each expose port to 127.0.0.1
// inside the guest, and optionally serves the split-egress proxy.
func Start(ctx context.Context, opts Options) (*Session, error) {
	if opts.Runtime == nil {
		return nil, errors.New("wrapper: runtime is nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	id, err := opts.Runtime.Create(ctx, opts.Spec)
	if err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithCancel(ctx)
	sess := &Session{
		Sandbox: id,
		Expose:  map[int]string{},
		rt:      opts.Runtime,
		scrub:   opts.Scrub,
		cancel:  cancel,
	}
	ok := false
	defer func() {
		if !ok {
			_ = sess.Close()
		}
	}()
	fwd := opts.Forward
	if fwd == nil {
		loop, err := NewLoopbackForwarder()
		if err != nil {
			return nil, err
		}
		fwd = loop
		sess.extra = loop
	}
	if pf, isProto := fwd.(*ProtocolForwarder); isProto && pf.Sandbox == "" {
		pf.Sandbox = id
	}
	sess.forward = fwd
	for _, port := range opts.Spec.ExposePorts {
		ln, err := net.Listen("tcp", listenAddr(opts.Bind, port))
		if err != nil {
			return nil, err
		}
		sess.listeners = append(sess.listeners, ln)
		sess.Expose[port] = ln.Addr().String()
		go sess.accept(runCtx, ln, port)
	}
	if opts.Proxy != nil && opts.ProxyListen != "" {
		ln, err := net.Listen("tcp", opts.ProxyListen)
		if err != nil {
			return nil, err
		}
		sess.listeners = append(sess.listeners, ln)
		srv := &http.Server{Handler: opts.Proxy, ReadHeaderTimeout: 10 * time.Second}
		sess.httpSrv = srv
		go func() { _ = srv.Serve(ln) }()
	}
	if opts.Log != nil {
		env := map[string]string{}
		for k, v := range opts.Spec.Env {
			env[k] = v
			if opts.Scrub != nil {
				env[k] = opts.Scrub(v)
			}
		}
		_, _ = opts.Log.Append(recorder.RecordEvent{
			EngagementID: opts.EngagementID,
			SessionID:    opts.Spec.SessionID,
			SandboxID:    string(id),
			Kind:         recorder.EventCommand,
			Data: map[string]any{
				"tool":    "wrap",
				"command": opts.Spec.WrappedCmd,
				"env":     env,
				"rootfs":  opts.Spec.RootFSPath,
				"expose":  opts.Spec.ExposePorts,
			},
		})
	}
	ok = true
	return sess, nil
}

// URL is the host reverse-proxy URL for a guest port.
func (s *Session) URL(port int) string {
	if s == nil || s.Expose[port] == "" {
		return ""
	}
	return "http://" + s.Expose[port]
}

// Close stops listeners and destroys the sandbox.
func (s *Session) Close() error {
	if s == nil {
		return nil
	}
	if s.cancel != nil {
		s.cancel()
	}
	if s.httpSrv != nil {
		_ = s.httpSrv.Close()
	}
	for _, ln := range s.listeners {
		_ = ln.Close()
	}
	if s.extra != nil {
		_ = s.extra.Close()
	}
	if s.rt != nil && s.Sandbox != "" {
		return s.rt.Destroy(context.Background(), s.Sandbox)
	}
	return nil
}

func (s *Session) accept(ctx context.Context, ln net.Listener, port int) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go s.serveConn(ctx, conn, port)
	}
}

func (s *Session) serveConn(ctx context.Context, client net.Conn, port int) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))
	if err := streamForward(ctx, s.forward, s.Sandbox, port, client); err != nil && !errors.Is(err, io.EOF) {
		s.writeBad(client, err)
	}
}

func (s *Session) writeBad(client net.Conn, err error) {
	msg := err.Error()
	if s.scrub != nil {
		msg = s.scrub(msg)
	}
	_, _ = fmt.Fprintf(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(msg), msg)
}

func listenAddr(bind string, port int) string {
	if bind == "" {
		bind = "127.0.0.1"
	}
	if bind == ":0" || bind == "127.0.0.1:0" {
		return "127.0.0.1:0"
	}
	return net.JoinHostPort(bind, strconv.Itoa(port))
}

// ProtocolForwarder speaks tcp_forward to pce-agentd on the control transport.
type ProtocolForwarder struct {
	Transport runtime.ControlTransport
	Sandbox   runtime.SandboxID
}

// DialControl opens one vsock session to pce-agentd.
func (f *ProtocolForwarder) DialControl(ctx context.Context, sandbox runtime.SandboxID) (net.Conn, error) {
	if f == nil || f.Transport == nil {
		return nil, errors.New("wrapper: control transport is nil")
	}
	id := sandbox
	if id == "" {
		id = f.Sandbox
	}
	return f.Transport.Dial(ctx, id, runtime.GuestAgentPort)
}

// Exchange dials the guest agent and exchanges one HTTP message.
func (f *ProtocolForwarder) Exchange(ctx context.Context, sandbox runtime.SandboxID, port int, request []byte) ([]byte, error) {
	if f == nil || f.Transport == nil {
		return nil, errors.New("wrapper: control transport is nil")
	}
	id := sandbox
	if id == "" {
		id = f.Sandbox
	}
	conn, err := f.Transport.Dial(ctx, id, runtime.GuestAgentPort)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return exchangeConn(ctx, conn, port, request)
}

func streamForward(ctx context.Context, fwd Forwarder, sandbox runtime.SandboxID, port int, client net.Conn) error {
	dial := func() (net.Conn, error) {
		switch f := fwd.(type) {
		case *LoopbackForwarder:
			return f.DialControl(ctx, sandbox)
		case *ProtocolForwarder:
			return f.DialControl(ctx, sandbox)
		default:
			return nil, errors.New("wrapper: forwarder cannot stream")
		}
	}
	conn, err := dial()
	if err != nil {
		return err
	}
	var opened runtime.TCPForwardResult
	err = runtime.Call(ctx, conn, "tcp-open", runtime.MethodTCPForward, runtime.TCPForwardParams{Port: port, WaitMs: -1}, &opened)
	conn.Close()
	if err != nil {
		return err
	}
	id := opened.ID
	if id == "" {
		return errors.New("wrapper: tcp_forward returned no id")
	}
	errCh := make(chan error, 2)
	var seq atomic.Int64
	next := func() string { return strconv.FormatInt(seq.Add(1), 10) }
	go func() {
		buf := make([]byte, 32*1024)
		for {
			_ = client.SetReadDeadline(time.Now().Add(30 * time.Second))
			n, rerr := client.Read(buf)
			if n > 0 {
				c, derr := dial()
				if derr != nil {
					errCh <- derr
					return
				}
				var out runtime.TCPForwardResult
				cerr := runtime.Call(ctx, c, id+"-w-"+next(), runtime.MethodTCPForward, runtime.TCPForwardParams{
					ID: id, DataB64: base64.StdEncoding.EncodeToString(buf[:n]), WaitMs: -1,
				}, &out)
				c.Close()
				if cerr != nil {
					errCh <- cerr
					return
				}
			}
			if rerr != nil {
				errCh <- rerr
				return
			}
		}
	}()
	go func() {
		for {
			if ctx.Err() != nil {
				errCh <- ctx.Err()
				return
			}
			c, derr := dial()
			if derr != nil {
				errCh <- derr
				return
			}
			callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			var out runtime.TCPForwardResult
			cerr := runtime.Call(callCtx, c, id+"-r-"+next(), runtime.MethodTCPForward, runtime.TCPForwardParams{ID: id, WaitMs: 200}, &out)
			cancel()
			c.Close()
			if cerr != nil {
				errCh <- cerr
				return
			}
			if out.DataB64 != "" {
				chunk, decErr := base64.StdEncoding.DecodeString(out.DataB64)
				if decErr != nil {
					errCh <- decErr
					return
				}
				if _, werr := client.Write(chunk); werr != nil {
					errCh <- werr
					return
				}
			}
			if out.EOF {
				errCh <- io.EOF
				return
			}
		}
	}()
	err = <-errCh
	if c, derr := dial(); derr == nil {
		var out runtime.TCPForwardResult
		_ = runtime.Call(context.Background(), c, id+"-close", runtime.MethodTCPForward, runtime.TCPForwardParams{ID: id, Close: true, WaitMs: -1}, &out)
		c.Close()
	}
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func exchangeConn(ctx context.Context, conn net.Conn, port int, request []byte) ([]byte, error) {
	id := fmt.Sprintf("fwd-%d", time.Now().UnixNano())
	var acc []byte
	sent := false
	for i := 0; i < 8; i++ {
		params := runtime.TCPForwardParams{ID: id, WaitMs: 1000}
		if !sent {
			params.Port = port
			params.DataB64 = base64.StdEncoding.EncodeToString(request)
			sent = true
		}
		var out runtime.TCPForwardResult
		callID := fmt.Sprintf("%s-%d", id, i)
		if err := runtime.Call(ctx, conn, callID, runtime.MethodTCPForward, params, &out); err != nil {
			return nil, err
		}
		if out.ID != "" {
			id = out.ID
		}
		if out.DataB64 != "" {
			chunk, err := base64.StdEncoding.DecodeString(out.DataB64)
			if err != nil {
				return nil, err
			}
			acc = append(acc, chunk...)
		}
		if out.EOF || responseComplete(acc) {
			var closed runtime.TCPForwardResult
			_ = runtime.Call(ctx, conn, callID+"-close", runtime.MethodTCPForward, runtime.TCPForwardParams{ID: id, Close: true, WaitMs: 50}, &closed)
			return acc, nil
		}
	}
	return nil, errors.New("wrapper: incomplete guest http response")
}

func responseComplete(raw []byte) bool {
	if len(raw) == 0 || !bytes.Contains(raw, []byte("\r\n\r\n")) {
		return false
	}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, err = io.ReadAll(resp.Body)
	return err == nil
}

// LoopbackForwarder is the mock-runtime stand-in for pce-agentd. It serves the
// guest protocol on a local TCP port and dials 127.0.0.1 for tcp_forward.
// A Firecracker guest uses the real agent over vsock instead.
type LoopbackForwarder struct {
	ln     net.Listener
	agent  *loopbackAgent
	cancel context.CancelFunc
}

// NewLoopbackForwarder starts the in-process agent.
func NewLoopbackForwarder() (*LoopbackForwarder, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	f := &LoopbackForwarder{ln: ln, agent: newLoopbackAgent(), cancel: cancel}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = runtime.Serve(ctx, c, f.agent.handle)
			}()
		}
	}()
	return f, nil
}

// Dial implements runtime.ControlTransport.
func (f *LoopbackForwarder) Dial(ctx context.Context, _ runtime.SandboxID, _ uint32) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", f.ln.Addr().String())
}

// DialControl opens one connection to the in-process agent.
func (f *LoopbackForwarder) DialControl(ctx context.Context, sandbox runtime.SandboxID) (net.Conn, error) {
	return f.Dial(ctx, sandbox, runtime.GuestAgentPort)
}

// Exchange forwards one HTTP request through the loopback agent.
func (f *LoopbackForwarder) Exchange(ctx context.Context, sandbox runtime.SandboxID, port int, request []byte) ([]byte, error) {
	conn, err := f.Dial(ctx, sandbox, runtime.GuestAgentPort)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return exchangeConn(ctx, conn, port, request)
}

// Close stops the loopback agent.
func (f *LoopbackForwarder) Close() error {
	if f.cancel != nil {
		f.cancel()
	}
	if f.ln != nil {
		return f.ln.Close()
	}
	return nil
}

type loopbackAgent struct {
	mu  sync.Mutex
	tcp map[string]net.Conn
}

func newLoopbackAgent() *loopbackAgent {
	return &loopbackAgent{tcp: map[string]net.Conn{}}
}

func (a *loopbackAgent) handle(_ context.Context, req runtime.Request) (any, error) {
	if req.Method != runtime.MethodTCPForward {
		return nil, fmt.Errorf("unsupported method %s", req.Method)
	}
	var p runtime.TCPForwardParams
	if err := runtime.DecodeParams(req.Params, &p); err != nil {
		return nil, err
	}
	return a.tcpForward(p)
}

func (a *loopbackAgent) tcpForward(p runtime.TCPForwardParams) (*runtime.TCPForwardResult, error) {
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
	_ = conn.SetReadDeadline(time.Now().Add(time.Duration(wait) * time.Millisecond))
	buf := make([]byte, 32*1024)
	n, readErr := conn.Read(buf)
	eof := errors.Is(readErr, io.EOF)
	if readErr != nil && !eof && !isTimeout(readErr) {
		return nil, readErr
	}
	if p.Close || eof {
		a.dropTCP(id)
	}
	return &runtime.TCPForwardResult{ID: id, DataB64: base64.StdEncoding.EncodeToString(buf[:n]), EOF: eof}, nil
}

func (a *loopbackAgent) tcpConn(p runtime.TCPForwardParams) (net.Conn, string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if id := p.ID; id != "" {
		if conn := a.tcp[id]; conn != nil {
			return conn, id, nil
		}
	}
	if p.Port < 1 || p.Port > 65535 {
		return nil, "", fmt.Errorf("tcp_forward: invalid port %d", p.Port)
	}
	id := p.ID
	if id == "" {
		id = fmt.Sprintf("tcp-%d", time.Now().UnixNano())
	}
	dialed, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p.Port))
	if err != nil {
		return nil, "", err
	}
	a.tcp[id] = dialed
	return dialed, id, nil
}

func (a *loopbackAgent) dropTCP(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if conn := a.tcp[id]; conn != nil {
		_ = conn.Close()
		delete(a.tcp, id)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
