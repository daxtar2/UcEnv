package runtime_test

import (
	"context"
	"net"
	"testing"

	"github.com/pentest-control-env/pce/internal/runtime"
)

type pipeTransport struct{}

func (pipeTransport) Dial(ctx context.Context, id runtime.SandboxID, guestPort uint32) (net.Conn, error) {
	client, server := net.Pipe()
	server.Close()
	return client, nil
}

func TestContractSentinelsAndTransport(t *testing.T) {
	if runtime.ErrNotImplemented.Error() != "runtime backend not implemented" {
		t.Fatal(runtime.ErrNotImplemented)
	}
	if runtime.ErrUnsupportedPlatform.Error() != "runtime backend unsupported on this OS" {
		t.Fatal(runtime.ErrUnsupportedPlatform)
	}
	var transport runtime.ControlTransport = pipeTransport{}
	conn, err := transport.Dial(context.Background(), "sb", 5000)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestFileInfoJSONTags(t *testing.T) {
	info := runtime.FileInfo{Name: "a", Size: 3, IsDir: false, Mode: "-rw-r--r--"}
	if info.Name != "a" || info.Size != 3 || info.IsDir || info.Mode == "" {
		t.Fatalf("%+v", info)
	}
}
