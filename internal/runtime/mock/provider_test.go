package mock

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pentest-control-env/pce/internal/runtime"
)

func TestProviderCreateDefaultsAndIsolation(t *testing.T) {
	p := New()
	if p.Name() != "mock" {
		t.Fatalf("name %s", p.Name())
	}
	spec := runtime.SandboxSpec{
		SessionID:   "s1",
		Env:         map[string]string{"FOO": "bar"},
		WrappedCmd:  []string{"/app/start.sh"},
		ExposePorts: []int{8787},
		CACertPEM:   []byte("CERT"),
		NetDevice:   &runtime.NetDeviceSpec{TapName: "tap0", GuestIP: "172.16.10.2/30"},
	}
	id, err := p.Create(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(id), "sb-") {
		t.Fatalf("id %s", id)
	}
	spec.Env["FOO"] = "mutated"
	spec.ExposePorts[0] = 1
	spec.NetDevice.TapName = "changed"
	spec.CACertPEM[0] = 'X'

	st, err := p.State(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if st.Paused || st.Destroyed || st.Spec.WorkDir != "/workspace" || st.Spec.VCPUs != 2 || st.Spec.MemoryMB != 1024 {
		t.Fatalf("state %+v", st)
	}
	if st.Spec.Env["FOO"] != "bar" || st.Spec.ExposePorts[0] != 8787 || st.Spec.NetDevice.TapName != "tap0" {
		t.Fatalf("spec leaked %+v", st.Spec)
	}
	if string(st.Spec.CACertPEM) != "CERT" {
		t.Fatalf("ca %q", st.Spec.CACertPEM)
	}
	st.Spec.Env["FOO"] = "x"
	st2, err := p.State(context.Background(), id)
	if err != nil || st2.Spec.Env["FOO"] != "bar" {
		t.Fatalf("state copy leaked: %+v %v", st2.Spec.Env, err)
	}
	ca, err := p.ReadFile(context.Background(), id, caCertPath, 0)
	if err != nil || string(ca) != "CERT" {
		t.Fatalf("ca file %q %v", ca, err)
	}
	if _, err := p.ReadFile(context.Background(), id, "/etc/passwd", 0); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("host passwd leaked: %v", err)
	}
	entries, err := p.ListDir(context.Background(), id, "/")
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name] = e.IsDir
	}
	if !names["workspace"] || !names["tmp"] || !names["etc"] {
		t.Fatalf("root entries %+v", entries)
	}
}

func TestExecFilesystemAndShell(t *testing.T) {
	p := New()
	id := mustCreate(t, p)
	ctx := context.Background()

	echo, err := p.Exec(ctx, id, runtime.ExecReq{Command: "/bin/echo", Args: []string{"hello", "world"}})
	if err != nil || echo.ExitCode != 0 || echo.Stdout != "hello world\n" || echo.TimedOut || echo.Truncated {
		t.Fatalf("echo %+v %v", echo, err)
	}
	nonew, err := p.Exec(ctx, id, runtime.ExecReq{Command: "echo", Args: []string{"-n", "x"}})
	if err != nil || nonew.Stdout != "x" {
		t.Fatalf("echo -n %+v %v", nonew, err)
	}
	pr, err := p.Exec(ctx, id, runtime.ExecReq{Command: "printf", Args: []string{`%s\n`, "hi"}})
	if err != nil || pr.Stdout != "hi\n" {
		t.Fatalf("printf %+v %v", pr, err)
	}
	falsy, err := p.Exec(ctx, id, runtime.ExecReq{Command: "false"})
	if err != nil || falsy.ExitCode != 1 {
		t.Fatalf("false %+v %v", falsy, err)
	}
	pwd, err := p.Exec(ctx, id, runtime.ExecReq{Command: "pwd"})
	if err != nil || pwd.Stdout != "/workspace\n" {
		t.Fatalf("pwd %+v %v", pwd, err)
	}
	uname, err := p.Exec(ctx, id, runtime.ExecReq{Command: "uname", Args: []string{"-a"}})
	if err != nil || !strings.Contains(uname.Stdout, "Linux") || !strings.Contains(uname.Stdout, "x86_64") {
		t.Fatalf("uname %+v %v", uname, err)
	}
	envOut, err := p.Exec(ctx, id, runtime.ExecReq{Command: "env", Env: map[string]string{"FOO": "bar"}})
	if err != nil || !strings.Contains(envOut.Stdout, "FOO=bar\n") || !strings.Contains(envOut.Stdout, "HOME=/root\n") {
		t.Fatalf("env %q %v", envOut.Stdout, err)
	}
	missing, err := p.Exec(ctx, id, runtime.ExecReq{Command: "not-a-command"})
	if err != nil || missing.ExitCode != 127 {
		t.Fatalf("missing %+v %v", missing, err)
	}
	if _, err := p.Exec(ctx, id, runtime.ExecReq{}); err == nil {
		t.Fatal("expected empty command error")
	}

	mk, err := p.Exec(ctx, id, runtime.ExecReq{Command: "mkdir", Args: []string{"-p", "nested/dir"}})
	if err != nil || mk.ExitCode != 0 {
		t.Fatalf("mkdir %+v %v", mk, err)
	}
	sh, err := p.Exec(ctx, id, runtime.ExecReq{Command: "sh", Args: []string{"-c", `echo hello > nested/dir/a.txt`}})
	if err != nil || sh.ExitCode != 0 || sh.Stdout != "" {
		t.Fatalf("sh %+v %v", sh, err)
	}
	cat, err := p.Exec(ctx, id, runtime.ExecReq{Command: "cat", Args: []string{"nested/dir/a.txt"}})
	if err != nil || cat.Stdout != "hello\n" {
		t.Fatalf("cat %+v %v", cat, err)
	}
	ls, err := p.Exec(ctx, id, runtime.ExecReq{Command: "ls", Args: []string{"-l", "nested/dir"}})
	if err != nil || !strings.Contains(ls.Stdout, "a.txt") {
		t.Fatalf("ls %+v %v", ls, err)
	}
	if _, err := p.Exec(ctx, id, runtime.ExecReq{Command: "cp", Args: []string{"nested/dir/a.txt", "copy.txt"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Exec(ctx, id, runtime.ExecReq{Command: "mv", Args: []string{"copy.txt", "moved.txt"}}); err != nil {
		t.Fatal(err)
	}
	moved, err := p.ReadFile(ctx, id, "moved.txt", 0)
	if err != nil || string(moved) != "hello\n" {
		t.Fatalf("moved %q %v", moved, err)
	}
	if _, err := p.ReadFile(ctx, id, "copy.txt", 0); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("copy still present %v", err)
	}
	if res, err := p.Exec(ctx, id, runtime.ExecReq{Command: "rm", Args: []string{"-rf", "nested"}}); err != nil || res.ExitCode != 0 {
		t.Fatalf("rm %+v %v", res, err)
	}
	if _, err := p.ListDir(ctx, id, "nested"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("nested remains %v", err)
	}

	big := strings.Repeat("abcdef", 20)
	trunc, err := p.Exec(ctx, id, runtime.ExecReq{Command: "echo", Args: []string{big}, MaxOutByte: 8})
	if err != nil || !trunc.Truncated || trunc.Stdout != big[:8] {
		t.Fatalf("trunc %+v %v", trunc, err)
	}

	if _, err := p.Exec(ctx, id, runtime.ExecReq{Command: "sleep", Args: []string{"10ms"}}); err != nil {
		t.Fatal(err)
	}
	timed, err := p.Exec(ctx, id, runtime.ExecReq{Command: "sleep", Args: []string{"30s"}, Timeout: 200 * time.Millisecond})
	if err != nil || !timed.TimedOut || timed.ExitCode != 124 {
		t.Fatalf("timeout %+v %v", timed, err)
	}
	if timed.DurationMs > 5000 {
		t.Fatalf("timeout took %dms", timed.DurationMs)
	}
}

func TestPauseCheckpointRollbackCloneDestroy(t *testing.T) {
	p := New()
	ctx := context.Background()
	id := mustCreate(t, p)
	if err := p.WriteFile(ctx, id, "/workspace/a.txt", []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := p.Pause(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := p.Pause(ctx, id); !errors.Is(err, ErrPaused) {
		t.Fatalf("double pause %v", err)
	}
	if _, err := p.Exec(ctx, id, runtime.ExecReq{Command: "echo", Args: []string{"x"}}); !errors.Is(err, ErrPaused) {
		t.Fatalf("exec while paused %v", err)
	}
	if err := p.WriteFile(ctx, id, "/workspace/a.txt", []byte("nope"), 0o644); !errors.Is(err, ErrPaused) {
		t.Fatalf("write while paused %v", err)
	}
	if _, err := p.ReadFile(ctx, id, "/workspace/a.txt", 0); !errors.Is(err, ErrPaused) {
		t.Fatalf("read while paused %v", err)
	}
	if _, err := p.OpenPTY(ctx, id, runtime.PTYOpts{}); !errors.Is(err, ErrPaused) {
		t.Fatalf("pty while paused %v", err)
	}
	snap, err := p.Checkpoint(ctx, id, "before")
	if err != nil {
		t.Fatal(err)
	}
	info, err := p.SnapshotInfo(ctx, snap)
	if err != nil || info.Label != "before" || !info.Paused || info.SandboxID != id {
		t.Fatalf("snap info %+v %v", info, err)
	}
	if err := p.Resume(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := p.Resume(ctx, id); !errors.Is(err, ErrNotPaused) {
		t.Fatalf("double resume %v", err)
	}
	if err := p.WriteFile(ctx, id, "/workspace/a.txt", []byte("v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteFile(ctx, id, "/workspace/b.txt", []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	running, err := p.Checkpoint(ctx, id, "dirty")
	if err != nil {
		t.Fatal(err)
	}
	runInfo, err := p.SnapshotInfo(ctx, running)
	if err != nil || runInfo.Paused {
		t.Fatalf("running snap %+v %v", runInfo, err)
	}
	if err := p.Rollback(ctx, id, snap); err != nil {
		t.Fatal(err)
	}
	st, err := p.State(ctx, id)
	if err != nil || !st.Paused {
		t.Fatalf("rollback should restore paused: %+v %v", st, err)
	}
	if err := p.Resume(ctx, id); err != nil {
		t.Fatal(err)
	}
	got, err := p.ReadFile(ctx, id, "/workspace/a.txt", 0)
	if err != nil || string(got) != "v1" {
		t.Fatalf("rolled back content %q %v", got, err)
	}
	if _, err := p.ReadFile(ctx, id, "/workspace/b.txt", 0); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("b.txt survived rollback %v", err)
	}

	cloneID, err := p.Clone(ctx, snap, runtime.SandboxSpec{SessionID: "worker-b", Env: map[string]string{"K": "v"}})
	if err != nil {
		t.Fatal(err)
	}
	cst, err := p.State(ctx, cloneID)
	if err != nil || cst.Paused || cst.OriginSnapshot != snap || cst.Spec.SessionID != "worker-b" {
		t.Fatalf("clone state %+v %v", cst, err)
	}
	cloneFile, err := p.ReadFile(ctx, cloneID, "/workspace/a.txt", 0)
	if err != nil || string(cloneFile) != "v1" {
		t.Fatalf("clone file %q %v", cloneFile, err)
	}
	if err := p.WriteFile(ctx, cloneID, "/workspace/a.txt", []byte("clone"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteFile(ctx, id, "/workspace/a.txt", []byte("origin"), 0o644); err != nil {
		t.Fatal(err)
	}
	originNow, _ := p.ReadFile(ctx, id, "/workspace/a.txt", 0)
	cloneNow, _ := p.ReadFile(ctx, cloneID, "/workspace/a.txt", 0)
	if string(originNow) != "origin" || string(cloneNow) != "clone" {
		t.Fatalf("isolation origin %q clone %q", originNow, cloneNow)
	}
	envOut, err := p.Exec(ctx, cloneID, runtime.ExecReq{Command: "env"})
	if err != nil || !strings.Contains(envOut.Stdout, "K=v\n") {
		t.Fatalf("clone env %q %v", envOut.Stdout, err)
	}

	if err := p.Destroy(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := p.Destroy(ctx, id); !errors.Is(err, ErrDestroyed) {
		t.Fatalf("second destroy %v", err)
	}
	dst, err := p.State(ctx, id)
	if err != nil || !dst.Destroyed {
		t.Fatalf("destroyed state %+v %v", dst, err)
	}
	if _, err := p.Exec(ctx, id, runtime.ExecReq{Command: "true"}); !errors.Is(err, ErrDestroyed) {
		t.Fatalf("exec destroyed %v", err)
	}
	again, err := p.Clone(ctx, snap, runtime.SandboxSpec{SessionID: "after-destroy"})
	if err != nil {
		t.Fatal(err)
	}
	body, err := p.ReadFile(ctx, again, "/workspace/a.txt", 0)
	if err != nil || string(body) != "v1" {
		t.Fatalf("clone after destroy %q %v", body, err)
	}
	if err := p.Rollback(ctx, again, runtime.SnapshotID("missing")); !errors.Is(err, ErrSnapshotNotFound) {
		t.Fatalf("missing snap %v", err)
	}
	if _, err := p.Exec(ctx, runtime.SandboxID("missing"), runtime.ExecReq{Command: "true"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing sandbox %v", err)
	}
}

func TestPauseInterruptsSleep(t *testing.T) {
	p := New()
	ctx := context.Background()
	id := mustCreate(t, p)
	errCh := make(chan error, 1)
	go func() {
		time.Sleep(80 * time.Millisecond)
		errCh <- p.Pause(ctx, id)
	}()
	_, err := p.Exec(ctx, id, runtime.ExecReq{Command: "sleep", Args: []string{"30s"}, Timeout: 10 * time.Second})
	if perr := <-errCh; perr != nil {
		t.Fatal(perr)
	}
	if !errors.Is(err, ErrPaused) {
		t.Fatalf("sleep pause: %v", err)
	}
}

func TestPTYSession(t *testing.T) {
	p := New()
	ctx := context.Background()
	id := mustCreate(t, p)
	sess, err := p.OpenPTY(ctx, id, runtime.PTYOpts{Command: "echo", Args: []string{"boot"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sess.ID(), "pty-") {
		t.Fatalf("id %s", sess.ID())
	}
	ps := sess.(*ptySession)
	if ps.rows != 24 || ps.cols != 80 {
		t.Fatalf("default size %dx%d", ps.rows, ps.cols)
	}
	buf := make([]byte, 64)
	n, err := sess.Read(buf)
	if err != nil || string(buf[:n]) != "boot\n" {
		t.Fatalf("boot read %q %v", buf[:n], err)
	}
	if _, err := sess.Write([]byte("echo hel")); err != nil {
		t.Fatal(err)
	}
	if _, err := sess.Write([]byte("lo\n")); err != nil {
		t.Fatal(err)
	}
	n, err = sess.Read(buf)
	if err != nil || string(buf[:n]) != "hello\n" {
		t.Fatalf("pty echo %q %v", buf[:n], err)
	}
	if err := sess.Resize(40, 120); err != nil {
		t.Fatal(err)
	}
	if ps.rows != 40 || ps.cols != 120 {
		t.Fatalf("resized %dx%d", ps.rows, ps.cols)
	}
	if err := sess.Resize(0, 10); err == nil {
		t.Fatal("expected zero size error")
	}
	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := sess.Write([]byte("echo x\n")); !errors.Is(err, ErrPTYClosed) {
		t.Fatalf("write after close %v", err)
	}
	if err := sess.Close(); !errors.Is(err, ErrPTYClosed) {
		t.Fatalf("double close %v", err)
	}

	sess2, err := p.OpenPTY(ctx, id, runtime.PTYOpts{})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		tmp := make([]byte, 8)
		_, readErr := sess2.Read(tmp)
		done <- readErr
	}()
	time.Sleep(30 * time.Millisecond)
	if err := sess2.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("read after close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("read did not unblock on close")
	}
}

func TestConcurrentExecAndWrite(t *testing.T) {
	p := New()
	ctx := context.Background()
	id := mustCreate(t, p)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := p.Exec(ctx, id, runtime.ExecReq{Command: "echo", Args: []string{"x"}})
			if err != nil || res.Stdout != "x\n" {
				t.Errorf("echo %v %+v", err, res)
			}
		}()
	}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := "/tmp/f" + string(rune('a'+i))
			if err := p.WriteFile(ctx, id, name, []byte("z"), 0o644); err != nil {
				t.Errorf("write %s: %v", name, err)
			}
			got, err := p.ReadFile(ctx, id, name, 0)
			if err != nil || string(got) != "z" {
				t.Errorf("read %s %q %v", name, got, err)
			}
		}(i)
	}
	wg.Wait()
}

func TestCancelledContextAndInvalidSpec(t *testing.T) {
	p := New()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.Create(ctx, runtime.SandboxSpec{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("create cancel %v", err)
	}
	if _, err := p.Create(context.Background(), runtime.SandboxSpec{VCPUs: -1}); err == nil {
		t.Fatal("expected negative vcpu error")
	}
	if _, err := p.Create(context.Background(), runtime.SandboxSpec{ExposePorts: []int{0}}); err == nil {
		t.Fatal("expected bad port error")
	}
}

func TestTwoSandboxesAreIndependent(t *testing.T) {
	p := New()
	ctx := context.Background()
	a := mustCreate(t, p)
	b := mustCreate(t, p)
	if err := p.WriteFile(ctx, a, "/workspace/only-a", []byte("A"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ReadFile(ctx, b, "/workspace/only-a", 0); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sandbox leak %v", err)
	}
}

func TestWriteFilePermAndMaxBytes(t *testing.T) {
	p := New()
	ctx := context.Background()
	id := mustCreate(t, p)
	if err := p.WriteFile(ctx, id, "/workspace/secret", []byte("abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err := p.ListDir(ctx, id, "/workspace")
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, e := range entries {
		if e.Name == "secret" {
			found = true
			if e.Mode != "-rw-------" || e.Size != 6 {
				t.Fatalf("entry %+v", e)
			}
		}
	}
	if !found {
		t.Fatalf("missing secret in %+v", entries)
	}
	part, err := p.ReadFile(ctx, id, "/workspace/secret", 3)
	if err != nil || string(part) != "abc" {
		t.Fatalf("max %q %v", part, err)
	}
	if _, err := p.ReadFile(ctx, id, "/workspace/secret", -1); err == nil {
		t.Fatal("expected negative maxBytes error")
	}
}

func TestShellRejectsPipes(t *testing.T) {
	p := New()
	id := mustCreate(t, p)
	res, err := p.Exec(context.Background(), id, runtime.ExecReq{Command: "bash", Args: []string{"-c", "echo a | cat"}})
	if err != nil || res.ExitCode != 1 || !strings.Contains(res.Stderr, "unsupported") {
		t.Fatalf("pipe %+v %v", res, err)
	}
}

func mustCreate(t *testing.T, p *Provider) runtime.SandboxID {
	t.Helper()
	id, err := p.Create(context.Background(), runtime.SandboxSpec{SessionID: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSplitArgs(t *testing.T) {
	got, err := splitArgs(`echo "hello world" 'x'`)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"echo", "hello world", "x"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %#v", got)
	}
	if _, err := splitArgs(`echo "unterminated`); err == nil {
		t.Fatal("expected quote error")
	}
}

func TestAppendRedirect(t *testing.T) {
	p := New()
	id := mustCreate(t, p)
	ctx := context.Background()
	if _, err := p.Exec(ctx, id, runtime.ExecReq{Command: "sh", Args: []string{"-c", "echo a >> /workspace/log"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Exec(ctx, id, runtime.ExecReq{Command: "sh", Args: []string{"-c", "echo b >> /workspace/log"}}); err != nil {
		t.Fatal(err)
	}
	got, err := p.ReadFile(ctx, id, "/workspace/log", 0)
	if err != nil || string(got) != "a\nb\n" {
		t.Fatalf("log %q %v", got, err)
	}
}

func TestDestroyUnblocksPTYRead(t *testing.T) {
	p := New()
	ctx := context.Background()
	id := mustCreate(t, p)
	sess, err := p.OpenPTY(ctx, id, runtime.PTYOpts{})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		buf := make([]byte, 4)
		_, _ = sess.Read(buf)
		close(done)
	}()
	time.Sleep(20 * time.Millisecond)
	if err := p.Destroy(ctx, id); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("destroy did not unblock pty read")
	}
}

func TestTouchAndID(t *testing.T) {
	p := New()
	id := mustCreate(t, p)
	res, err := p.Exec(context.Background(), id, runtime.ExecReq{Command: "touch", Args: []string{"empty.txt"}})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	got, err := p.ReadFile(context.Background(), id, "empty.txt", 0)
	if err != nil || len(got) != 0 {
		t.Fatalf("touch %q %v", got, err)
	}
	idOut, err := p.Exec(context.Background(), id, runtime.ExecReq{Command: "id"})
	if err != nil || !strings.Contains(idOut.Stdout, "uid=0(root)") {
		t.Fatalf("id %+v %v", idOut, err)
	}
}

func TestRelativeWorkDir(t *testing.T) {
	p := New()
	id, err := p.Create(context.Background(), runtime.SandboxSpec{WorkDir: "custom"})
	if err != nil {
		t.Fatal(err)
	}
	pwd, err := p.Exec(context.Background(), id, runtime.ExecReq{Command: "pwd"})
	if err != nil || pwd.Stdout != "/custom\n" {
		t.Fatalf("pwd %+v %v", pwd, err)
	}
}
