package wrapper

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pentest-control-env/pce/internal/runtime"
	"github.com/pentest-control-env/pce/internal/runtime/mock"
)

func TestExposeStreamsSSE(t *testing.T) {
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: one\n\n")
		flusher.Flush()
		time.Sleep(50 * time.Millisecond)
		_, _ = io.WriteString(w, "data: two\n\n")
		flusher.Flush()
	}))
	defer guest.Close()
	port := guest.Listener.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sess, err := Start(ctx, Options{
		Runtime: mock.New(),
		Spec:    runtime.SandboxSpec{ExposePorts: []int{port}},
		Bind:    "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	conn, err := net.Dial("tcp", sess.Expose[port])
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var body strings.Builder
	buf := make([]byte, 1024)
	for !strings.Contains(body.String(), "data: two") {
		n, err := conn.Read(buf)
		if n > 0 {
			body.Write(buf[:n])
		}
		if err != nil {
			t.Fatalf("read %v body %q", err, body.String())
		}
	}
	if !strings.Contains(body.String(), "data: one") {
		t.Fatalf("body %s", body.String())
	}
}

func TestExposeSSESurvives30s(t *testing.T) {
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: one\n\n")
		flusher.Flush()
		time.Sleep(31 * time.Second)
		_, _ = io.WriteString(w, "data: two\n\n")
		flusher.Flush()
	}))
	defer guest.Close()
	port := guest.Listener.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sess, err := Start(ctx, Options{
		Runtime: mock.New(),
		Spec:    runtime.SandboxSpec{ExposePorts: []int{port}},
		Bind:    "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	conn, err := net.Dial("tcp", sess.Expose[port])
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(45 * time.Second))
	var body strings.Builder
	buf := make([]byte, 1024)
	for !strings.Contains(body.String(), "data: two") {
		n, err := conn.Read(buf)
		if n > 0 {
			body.Write(buf[:n])
		}
		if err != nil {
			t.Fatalf("read %v body %q", err, body.String())
		}
	}
	if !strings.Contains(body.String(), "data: one") {
		t.Fatalf("body %s", body.String())
	}
}
