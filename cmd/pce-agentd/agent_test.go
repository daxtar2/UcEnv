package main

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/pentest-control-env/pce/internal/runtime"
)

func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "pce-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestAgentExecPingFSAndTCP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := net.Listen("unix", filepath.Join(shortDir(t), "agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = serve(ctx, ln, newAgent()) }()

	conn := dialAgent(t, ln.Addr().String())
	defer conn.Close()
	callCtx, cancelCall := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelCall()

	var pong runtime.PingResult
	if err := runtime.Call(callCtx, conn, "ping-1", runtime.MethodPing, nil, &pong); err != nil || !pong.Pong {
		t.Fatalf("ping %+v %v", pong, err)
	}

	dir := shortDir(t)
	payload := []byte("hello-agent")
	var wrote runtime.OKResult
	if err := runtime.Call(callCtx, conn, "fs-w", runtime.MethodFSWrite, runtime.FSWriteParams{
		Path:    filepath.Join(dir, "note.txt"),
		DataB64: base64.StdEncoding.EncodeToString(payload),
		Perm:    0o600,
	}, &wrote); err != nil || !wrote.OK {
		t.Fatalf("write %+v %v", wrote, err)
	}
	var got runtime.FSReadResult
	if err := runtime.Call(callCtx, conn, "fs-r", runtime.MethodFSRead, runtime.FSReadParams{
		Path: filepath.Join(dir, "note.txt"),
	}, &got); err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(got.DataB64)
	if err != nil || string(decoded) != string(payload) {
		t.Fatalf("read %q %v", decoded, err)
	}
	var listed runtime.FSListResult
	if err := runtime.Call(callCtx, conn, "fs-l", runtime.MethodFSList, runtime.FSListParams{Path: dir}, &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Entries) != 1 || listed.Entries[0].Name != "note.txt" || listed.Entries[0].IsDir {
		t.Fatalf("list %+v", listed.Entries)
	}

	var execOut runtime.ExecOutput
	if err := runtime.Call(callCtx, conn, "ex-1", runtime.MethodExec, runtime.ExecParams{
		Command: "/bin/echo",
		Args:    []string{"from-agent"},
	}, &execOut); err != nil {
		t.Fatal(err)
	}
	if execOut.ExitCode != 0 || execOut.Stdout != "from-agent\n" || execOut.TimedOut {
		t.Fatalf("exec %+v", execOut)
	}

	err = runtime.Call(callCtx, conn, "bad", "nope", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "unknown method") {
		t.Fatalf("unknown %v", err)
	}

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() {
		c, err := tcpLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 16)
		n, _ := c.Read(buf)
		if string(buf[:n]) == "ping" {
			_, _ = c.Write([]byte("pong"))
		}
	}()
	port := tcpLn.Addr().(*net.TCPAddr).Port
	var fwd runtime.TCPForwardResult
	if err := runtime.Call(callCtx, conn, "tcp-1", runtime.MethodTCPForward, runtime.TCPForwardParams{
		Port:    port,
		DataB64: base64.StdEncoding.EncodeToString([]byte("ping")),
		WaitMs:  500,
		Close:   true,
	}, &fwd); err != nil {
		t.Fatal(err)
	}
	body, err := base64.StdEncoding.DecodeString(fwd.DataB64)
	if err != nil || string(body) != "pong" {
		t.Fatalf("tcp %q %v %+v", body, err, fwd)
	}
}

func TestExecTimeoutKillsProcessGroup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := net.Listen("unix", filepath.Join(shortDir(t), "agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = serve(ctx, ln, newAgent()) }()
	conn := dialAgent(t, ln.Addr().String())
	defer conn.Close()

	pidFile := filepath.Join(shortDir(t), "child.pid")
	script := "sleep 60 & echo $! > " + shellQuote(pidFile) + "; wait"
	callCtx, cancelCall := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelCall()
	var out runtime.ExecOutput
	err = runtime.Call(callCtx, conn, "kill-1", runtime.MethodExec, runtime.ExecParams{
		Command:   "/bin/sh",
		Args:      []string{"-c", script},
		TimeoutMs: 400,
	}, &out)
	if err != nil {
		t.Fatal(err)
	}
	if !out.TimedOut || out.ExitCode != 124 {
		t.Fatalf("expected timeout result, got %+v", out)
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("pid %q: %v", raw, err)
	}
	if processAlive(pid) {
		t.Fatalf("child %d still alive after group SIGKILL", pid)
	}
	cmd, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if strings.Contains(string(cmd), "sleep") {
		t.Fatalf("sleep cmdline still present: %q", cmd)
	}
}

func TestExecCancelKillsProcessGroup(t *testing.T) {
	pidFile := filepath.Join(shortDir(t), "child.pid")
	script := "sleep 60 & echo $! > " + shellQuote(pidFile) + "; wait"
	callCtx, cancelCall := context.WithCancel(context.Background())
	go func() {
		time.Sleep(200 * time.Millisecond)
		cancelCall()
	}()
	_, err := runExec(callCtx, runtime.ExecParams{
		Command:   "/bin/sh",
		Args:      []string{"-c", script},
		TimeoutMs: 30000,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	var raw []byte
	for time.Now().Before(deadline) {
		raw, err = os.ReadFile(pidFile)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if processAlive(pid) {
		t.Fatalf("child %d still alive after cancel", pid)
	}
}

func TestPTYEcho(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := net.Listen("unix", filepath.Join(shortDir(t), "agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = serve(ctx, ln, newAgent()) }()
	conn := dialAgent(t, ln.Addr().String())
	defer conn.Close()
	callCtx, cancelCall := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelCall()

	var opened runtime.PTYOpenResult
	if err := runtime.Call(callCtx, conn, "pty-1", runtime.MethodPTYOpen, runtime.PTYOpenParams{
		Command: "/bin/echo",
		Args:    []string{"pty-hi"},
		Rows:    24,
		Cols:    80,
	}, &opened); err != nil {
		t.Fatal(err)
	}
	var data runtime.PTYDataResult
	if err := runtime.Call(callCtx, conn, "pty-2", runtime.MethodPTYWrite, runtime.PTYWriteParams{
		PTYID:  opened.PTYID,
		WaitMs: 500,
	}, &data); err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(data.DataB64)
	if err != nil || !strings.Contains(string(decoded), "pty-hi") {
		t.Fatalf("pty out %q %v", decoded, err)
	}
	var resized runtime.OKResult
	if err := runtime.Call(callCtx, conn, "pty-3", runtime.MethodPTYResize, runtime.PTYResizeParams{
		PTYID: opened.PTYID, Rows: 40, Cols: 120,
	}, &resized); err != nil || !resized.OK {
		t.Fatalf("resize %+v %v", resized, err)
	}
	var closed runtime.OKResult
	if err := runtime.Call(callCtx, conn, "pty-4", runtime.MethodPTYClose, runtime.PTYCloseParams{PTYID: opened.PTYID}, &closed); err != nil || !closed.OK {
		t.Fatalf("close %+v %v", closed, err)
	}
}

func TestConcurrentPing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := net.Listen("unix", filepath.Join(shortDir(t), "agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = serve(ctx, ln, newAgent()) }()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			conn := dialAgent(t, ln.Addr().String())
			defer conn.Close()
			callCtx, cancelCall := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancelCall()
			var pong runtime.PingResult
			if err := runtime.Call(callCtx, conn, "p", runtime.MethodPing, nil, &pong); err != nil || !pong.Pong {
				t.Errorf("ping %d: %+v %v", i, pong, err)
			}
		}(i)
	}
	wg.Wait()
}

func TestSuperviseStopsProcessGroup(t *testing.T) {
	pidFile := filepath.Join(shortDir(t), "sup.pid")
	script := "sleep 60 & echo $! > " + shellQuote(pidFile) + "; wait"
	ctx, cancel := context.WithCancel(context.Background())
	stop, err := supervise(ctx, []string{"/bin/sh", "-c", script})
	if err != nil {
		t.Fatal(err)
	}
	waitForFile(t, pidFile)
	cancel()
	stop()
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if processAlive(pid) {
		t.Fatalf("supervised child %d still alive", pid)
	}
}

func TestWrappedCmdline(t *testing.T) {
	encoded := encodeWrapped([]string{"/app/start.sh", "-addr", ":8787"})
	argv, err := parseWrappedCmdline("console=ttyS0 pce.wrapped=" + encoded + " init=/sbin/pce-init")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(argv, " ") != "/app/start.sh -addr :8787" {
		t.Fatalf("argv %#v", argv)
	}
	got, err := splitArgs(`/bin/echo "hello world"`)
	if err != nil || strings.Join(got, "|") != "/bin/echo|hello world" {
		t.Fatalf("%#v %v", got, err)
	}
}

func TestVsockSpecParse(t *testing.T) {
	port, err := parseVsockPort("vsock://:5000")
	if err != nil || port != 5000 {
		t.Fatalf("port %d %v", port, err)
	}
	if _, err := parseVsockPort("vsock://"); err == nil {
		t.Fatal("expected empty vsock port to fail")
	}
}

func dialAgent(t *testing.T, path string) net.Conn {
	t.Helper()
	var last error
	for i := 0; i < 50; i++ {
		conn, err := net.Dial("unix", path)
		if err == nil {
			return conn
		}
		last = err
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal(last)
	return nil
}

func processAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil
}

func shellQuote(path string) string {
	return "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
}

func waitForFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("file %s did not appear", path)
}
