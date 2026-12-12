//go:build linux

package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"

	"github.com/pentest-control-env/pce/internal/runtime"
)

// FCClient is a Firecracker REST client over the API Unix socket.
type FCClient struct {
	httpc *http.Client
}

// NewFCClient dials sock for every request.
func NewFCClient(sock string) *FCClient {
	return &FCClient{
		httpc: &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", sock)
				},
			},
		},
	}
}

func (c *FCClient) PutMachineConfig(ctx context.Context, vcpus int, memMiB int64) error {
	return c.do(ctx, http.MethodPut, "/machine-config", map[string]any{
		"vcpu_count":   vcpus,
		"mem_size_mib": memMiB,
		"smt":          false,
	})
}

func (c *FCClient) PutBootSource(ctx context.Context, kernel, bootArgs string) error {
	return c.do(ctx, http.MethodPut, "/boot-source", map[string]any{
		"kernel_image_path": kernel,
		"boot_args":         bootArgs,
	})
}

func (c *FCClient) PutRootDrive(ctx context.Context, pathOnHost string) error {
	return c.do(ctx, http.MethodPut, "/drives/rootfs", map[string]any{
		"drive_id":       "rootfs",
		"path_on_host":   pathOnHost,
		"is_root_device": true,
		"is_read_only":   false,
	})
}

func (c *FCClient) PutNetwork(ctx context.Context, dev *runtime.NetDeviceSpec) error {
	return c.do(ctx, http.MethodPut, "/network-interfaces/eth0", map[string]any{
		"iface_id":      "eth0",
		"guest_mac":     dev.GuestMAC,
		"host_dev_name": dev.TapName,
	})
}

func (c *FCClient) PutVsock(ctx context.Context, cid uint32, udsPath string) error {
	return c.do(ctx, http.MethodPut, "/vsock", map[string]any{
		"guest_cid": cid,
		"uds_path":  udsPath,
	})
}

func (c *FCClient) InstanceStart(ctx context.Context) error {
	return c.do(ctx, http.MethodPut, "/actions", map[string]string{
		"action_type": "InstanceStart",
	})
}

func (c *FCClient) PatchVM(ctx context.Context, state string) error {
	return c.do(ctx, http.MethodPatch, "/vm", map[string]string{"state": state})
}

func (c *FCClient) PutSnapshotCreate(ctx context.Context, vmstate, mem string) error {
	return c.do(ctx, http.MethodPut, "/snapshot/create", map[string]string{
		"snapshot_type": "Full",
		"snapshot_path": vmstate,
		"mem_file_path": mem,
	})
}

func (c *FCClient) PutSnapshotLoad(ctx context.Context, vmstate, mem string) error {
	return c.do(ctx, http.MethodPut, "/snapshot/load", map[string]any{
		"snapshot_path": vmstate,
		"mem_backend": map[string]string{
			"backend_path": mem,
			"backend_type": "File",
		},
		"enable_diff_snapshots": false,
		"resume_vm":             true,
	})
}

func (c *FCClient) do(ctx context.Context, method, path string, body any) error {
	buf, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("firecracker %s %s: %s: %s", method, path, resp.Status, bytes.TrimSpace(respBody))
	}
	return nil
}
