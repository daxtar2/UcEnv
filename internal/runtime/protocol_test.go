package runtime

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestFrameRoundTrip(t *testing.T) {
	payload := []byte(`{"id":"req-1","method":"ping","params":{}}`)
	var buf bytes.Buffer
	if err := WriteFrame(&buf, payload); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	if len(raw) != 4+len(payload) {
		t.Fatalf("len %d", len(raw))
	}
	if got := binary.BigEndian.Uint32(raw[:4]); int(got) != len(payload) {
		t.Fatalf("length prefix %d", got)
	}
	got, err := ReadFrame(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload %s", got)
	}
}

func TestFrameRejectsEmptyAndOversized(t *testing.T) {
	if err := WriteFrame(io.Discard, nil); err == nil {
		t.Fatal("expected empty write error")
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], MaxFrameBytes+1)
	_, err := ReadFrame(bytes.NewReader(hdr[:]))
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversize: %v", err)
	}
	binary.BigEndian.PutUint32(hdr[:], 0)
	if _, err := ReadFrame(bytes.NewReader(hdr[:])); err == nil {
		t.Fatal("expected empty frame error")
	}
}

func TestCallPingOverPipe(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	done := make(chan error, 1)
	go func() {
		done <- Serve(context.Background(), server, func(ctx context.Context, req Request) (any, error) {
			if req.Method != MethodPing || req.ID != "req-1" {
				t.Errorf("req %+v", req)
			}
			return PingResult{Pong: true}, nil
		})
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var pong PingResult
	if err := Call(ctx, client, "req-1", MethodPing, map[string]any{}, &pong); err != nil {
		t.Fatal(err)
	}
	if !pong.Pong {
		t.Fatal("expected pong")
	}
	client.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestCallRemoteErrorAndBadID(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		_ = Serve(context.Background(), server, func(ctx context.Context, req Request) (any, error) {
			return nil, errors.New("boom")
		})
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := Call(ctx, client, "req-9", MethodPing, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err %v", err)
	}
}

func TestResponseJSONIncludesEmptyError(t *testing.T) {
	resp := Response{ID: "req-1", OK: true, Result: PingResult{Pong: true}}
	raw, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"error":""`)) || !bytes.Contains(raw, []byte(`"ok":true`)) {
		t.Fatalf("json %s", raw)
	}
}

func TestDecodeParamsMissing(t *testing.T) {
	var p ExecParams
	if err := DecodeParams(nil, &p); err != nil {
		t.Fatal(err)
	}
	if err := DecodeParams(json.RawMessage("null"), &p); err != nil {
		t.Fatal(err)
	}
}

func TestServeInvalidJSON(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		_ = Serve(context.Background(), server, func(ctx context.Context, req Request) (any, error) {
			return PingResult{Pong: true}, nil
		})
	}()
	if err := WriteFrame(client, []byte("{")); err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := ReadJSON(client, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.OK || !strings.Contains(resp.Error, "invalid") {
		t.Fatalf("%+v", resp)
	}
}
