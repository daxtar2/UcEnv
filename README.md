# PentestControlEnv (`pce`)

`pce` is a host control plane for authorized penetration-test agents. The guest runs in a MicroVM. The host owns policy, credentials, egress, and the flight recorder. There is no Docker dependency and no shared-kernel sandbox.

```text
+-----------------------------------------------------------------------+
|                       Host control plane                              |
|                                                                       |
|  [Mode A: MCP server]             [Mode B: black-box wrapper]         |
|   Claude Code / CAI / ARTEX-MCP    original ARTEX or a single agent   |
|           |                                   |                       |
|           v                                   v                       |
|  +-----------------------------------------------------------------+  |
|  |   Policy engine · loop breaker · HITL                           |  |
|  +-----------------------------------------------------------------+  |
|           | command gate                      ^ pre-flight gate       |
|           v                                   |                       |
|  +-------------------------+    +----------------------------------+  |
|  | RuntimeProvider         |    | Split-egress gateway             |  |
|  | Firecracker · vz · mock |    | SafeDial · MITM CA · health      |  |
|  +-------------------------+    +----------------------------------+  |
|           | virtio-vsock                      |                       |
|  +-----------------------------------------------------------------+  |
|  | Flight recorder (hash chain, scrubbing, ATIF, OTel, replay)     |  |
|  +-----------------------------------------------------------------+  |
+-----------|-----------------------------------|-----------------------+
            v                                   |
+-----------------------------------------------------------------------+
|  Guest Linux · pce-agentd on vsock :5000                              |
|  exec / pty / fs / tcp_forward                                        |
|  No real LLM key and no real target credential in the guest           |
+-----------------------------------------------------------------------+
```

Mode A gives each `session_id` its own sandbox. The nine MCP tools are `sandbox_exec`, `sandbox_pty_open`, `sandbox_pty_write`, `sandbox_pty_close`, `sandbox_read_file`, `sandbox_write_file`, `sandbox_list_dir`, `sandbox_traffic_search`, and `sandbox_traffic_get`.

Mode B starts one wrapped process under `pce-agentd`. LLM egress is a separate allow list and is the only place an LLM key is inserted. Target egress stays on the scope list, target credentials, policy, and the health breaker. `--expose` is reverse-proxied to `127.0.0.1` on the host through the guest `tcp_forward` channel.

A destructive command on `prod-safe` pauses for HITL (`pce approve`). A destructive HTTP method on the proxy is refused with HTTP 451 before the bytes are sent. The guest is not asked to sit paused in the middle of a proxied request.

## Verify the tree

```bash
go vet ./...
go test -race ./...
GOOS=linux go build ./...
GOOS=darwin go build ./...
GOOS=linux CGO_ENABLED=0 go build -o pce-agentd ./cmd/pce-agentd
```

`go test ./...` uses the mock runtime. It does not need `/dev/kvm`. The Firecracker boot path is `go test -tags=integration ./internal/runtime/firecracker/` on a Linux host with KVM; that test skips when `/dev/kvm` is missing.

Check an engagement before starting anything:

```bash
go run ./cmd/pce validate -f examples/engagement.prod-safe.yaml
```

## Linux KVM

1. Confirm `/dev/kvm` is present and the Firecracker binary is on `PATH`.
2. Place a guest kernel at the `kernel_path` in the engagement (a Linux `vmlinux` with virtio-vsock).
3. Build a rootfs without the Docker daemon. `images/rootfs/oci-to-ext4.sh` copies an OCI image with `skopeo` and packs it into ext4. It has to run as root so it can mount the image.

```bash
sudo ./images/rootfs/oci-to-ext4.sh ghcr.example/artex:latest /var/lib/pce/artex.ext4
```

4. Set `runtime.provider` to `firecracker` and point `kernel_path`, `rootfs_path`, and `snapshot_dir` at those files.
5. Export credential env vars named by the engagement (`ANTHROPIC_API_KEY`, `TARGET_USER_A_TOKEN`, and any others). The guest only ever sees `{{CRED_*}}` placeholders.
6. Start the tool plane:

```bash
pce serve -f /etc/pce/engagement.yaml --http 0.0.0.0:9000
```

`pce approve --api http://127.0.0.1:18790` answers L2 pauses. `pce verify-log`, `pce export`, and `pce replay` read the run directory under `spec.recorder.output_dir`.

## Claude Code

Stdio, on the same machine as `pce`:

```json
{
  "mcpServers": {
    "pce": {
      "command": "pce",
      "args": ["serve", "-f", "/etc/pce/engagement.yaml", "--stdio"]
    }
  }
}
```

Streamable HTTP, including a laptop talking to a Linux KVM host:

```json
{
  "mcpServers": {
    "pce": {
      "type": "http",
      "url": "http://kvm-host:9000/mcp"
    }
  }
}
```

POST `/mcp` is one JSON-RPC message (`initialize`, `tools/list`, `tools/call`). Stdio accepts a JSON line or a `Content-Length` frame.

## ARTEX, mode B

Keep the real LLM key in the host environment. Pass the placeholder into the guest:

```bash
pce wrap -f examples/engagement.artex-wrap.yaml \
  --rootfs /var/lib/pce/artex.ext4 \
  --cmd "/app/start.sh -addr :8787" \
  --expose 8787 \
  --env ANTHROPIC_API_KEY='{{CRED_LLM_ANTHROPIC}}'
```

The UI is then on `http://127.0.0.1:8787`. That listener is a host-side reverse proxy into the guest. It does not open the guest network to the LAN. Calls to the configured LLM hosts go out the management channel, where the placeholder is replaced. Every other host is the attack channel.
