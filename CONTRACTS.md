# PentestControlEnv (`pce`) — 核心接口与协议契约规范

本文件定义了各层之间的精确 Go 接口、Firecracker 控制与 `vsock` 握手协议、Guest `pce-agentd` 线协议、`engagement.yaml` 配置 Schema、MCP 工具定义与 CLI 规范。**实现时必须严格遵守以下类型定义与字段语义。**

---

## 1. Go 核心抽象接口

### 1.1 Plane 1：`RuntimeProvider` & `ControlTransport`

文件：`internal/runtime/provider.go`、`internal/runtime/transport.go`

```go
package runtime

import (
	"context"
	"errors"
	"net"
	"time"
)

var (
	ErrNotImplemented      = errors.New("runtime backend not implemented")
	ErrUnsupportedPlatform = errors.New("runtime backend unsupported on this OS")
)

type SandboxID string
type SnapshotID string

type SandboxSpec struct {
	EngagementID string
	SessionID    string            // 模式 A 按 Worker/Session 隔离；模式 B 为主任务 ID
	KernelPath   string            // Linux vmlinux 内核路径
	RootFSPath   string            // 基础 ext4 rootfs 路径（Create 时做 CoW 副本，绝不原地写脏）
	WorkDir      string            // 沙箱内工作目录，默认 /workspace
	Env          map[string]string // 仅允许注入非敏感环境变量与 {{CRED_*}} 占位符
	WrappedCmd   []string          // 模式 B 托管单体 Agent 时由 pce-agentd 启动的入口命令
	ExposePorts  []int             // 模式 B 需经 vsock 转发到宿主机 127.0.0.1 的内部端口（如 8787）
	VCPUs        int               // 默认 2
	MemoryMB     int64             // 默认 1024
	CACertPEM    []byte            // 宿主机生成的 MITM Root CA（注入 Guest 信任库）
	NetDevice    *NetDeviceSpec    // 由 NetworkEnforcer 分配的 TAP/NetNS（Linux）或 socketpair（Darwin）
}

type NetDeviceSpec struct {
	TapName    string // Linux TAP 设备名，如 tap-pce01
	NetNS      string // Linux NetNS 路径/名称
	GuestIP    string // 如 172.16.10.2/30
	HostIP     string // 如 172.16.10.1/30
	GuestMAC   string // 固定分配 MAC
	ProxyAddr  string // Guest 访问宿主机代理的地址，如 http://172.16.10.1:18888
	SocketFD   int    // v0.2 macOS vz FileHandleNetworkDeviceAttachment 预留
}

type ExecReq struct {
	Command    string
	Args       []string
	WorkDir    string
	Env        map[string]string
	Timeout    time.Duration // 默认 60s，超时必须 SIGKILL 整个进程组 (-pgid)
	MaxOutByte int64         // 默认 256KB
}

type ExecResult struct {
	ExitCode   int
	Stdout     string
	Stderr     string
	Truncated  bool
	DurationMs int64
	TimedOut   bool
}

type PTYOpts struct {
	Command string
	Args    []string
	WorkDir string
	Rows    uint16
	Cols    uint16
}

type PTYSession interface {
	ID() string
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Resize(rows, cols uint16) error
	Close() error
}

type FileInfo struct {
	Name  string `json:"name"`
	Size  int64  `json:"size"`
	IsDir bool   `json:"is_dir"`
	Mode  string `json:"mode"`
}

type RuntimeProvider interface {
	Name() string // "firecracker" | "vz" | "mock"
	Create(ctx context.Context, spec SandboxSpec) (SandboxID, error)
	Exec(ctx context.Context, id SandboxID, req ExecReq) (*ExecResult, error)
	OpenPTY(ctx context.Context, id SandboxID, opts PTYOpts) (PTYSession, error)
	ReadFile(ctx context.Context, id SandboxID, path string, maxBytes int64) ([]byte, error)
	WriteFile(ctx context.Context, id SandboxID, path string, data []byte, perm uint32) error
	ListDir(ctx context.Context, id SandboxID, path string) ([]FileInfo, error)
	Pause(ctx context.Context, id SandboxID) error
	Resume(ctx context.Context, id SandboxID) error
	Checkpoint(ctx context.Context, id SandboxID, label string) (SnapshotID, error)
	Rollback(ctx context.Context, id SandboxID, snap SnapshotID) error
	Clone(ctx context.Context, snap SnapshotID, spec SandboxSpec) (SandboxID, error)
	Destroy(ctx context.Context, id SandboxID) error
}

// ControlTransport 抽象宿主机到 Guest pce-agentd 的连接：
// - Linux Firecracker: 连接 Firecracker vsock UDS 并执行 "CONNECT <port>\n" 握手
// - macOS vz (v0.2):   调用 vz.VirtioSocketDevice.Connect(port)
// - Mock/UnitTest:     net.Pipe 或 Unix Domain Socket
type ControlTransport interface {
	Dial(ctx context.Context, id SandboxID, guestPort uint32) (net.Conn, error)
}
```

### 1.2 Plane 2：`NetworkEnforcer` & `AuthProvider`

文件：`internal/network/enforcer.go`、`internal/network/cred.go`

```go
package network

import (
	"context"
	"net/http"

	"github.com/pentest-control-env/pce/internal/runtime"
)

type SandboxNetConfig struct {
	SandboxID        string
	ProxyPort        int      // 宿主机 Split-Egress 代理监听端口
	TransparentPort  int      // Linux nftables REDIRECT/TPROXY 透明代理端口（可选与 ProxyPort 分离）
	TargetAllowCIDRs []string // 供内核层 nftables 做 L3/L4 非 HTTP 流量硬过滤
	TargetDenyCIDRs  []string // 默认强制含 169.254.169.254/32 等
	ExposePorts      []int
}

type NetworkEnforcer interface {
	Setup(ctx context.Context, cfg SandboxNetConfig) (*runtime.NetDeviceSpec, error)
	Teardown(ctx context.Context, sandboxID string) error
}

type InjectResult struct {
	InjectedNames []string
	ExfilBlocked  bool   // 占位符被发往非 bind_hosts 目标时必须为 true
	ExfilDetail   string
}

type AuthProvider interface {
	InjectRequest(req *http.Request, body []byte) (newBody []byte, res InjectResult, err error)
	Scrub(input string) string
	ScrubBytes(input []byte) []byte
}
```

### 1.3 Plane 3：`PolicyEngine` & `HITLNotifier`

文件：`internal/policy/engine.go`、`internal/policy/notifier.go`

```go
package policy

import (
	"context"
	"time"
)

type Action string

const (
	ActionAllow      Action = "allow"
	ActionL1Deny     Action = "l1_deny"
	ActionL2PauseAsk Action = "l2_pause_ask"
)

type CommandEvalInput struct {
	EngagementID string
	SessionID    string
	SandboxID    string
	Command      string
	WorkDir      string
}

type NetworkEvalInput struct {
	EngagementID string
	SessionID    string
	SandboxID    string
	Method       string
	Host         string
	Port         int
	Path         string
	Query        string
	Headers      map[string]string
	BodyPreview  string // 仅传脱敏后正文前 4KB
}

type Decision struct {
	Action  Action `json:"action"`
	RuleID  string `json:"rule_id"`
	Reason  string `json:"reason"`
	Details string `json:"details,omitempty"`
}

type PolicyEngine interface {
	EvalCommand(ctx context.Context, in CommandEvalInput) Decision
	EvalNetwork(ctx context.Context, in NetworkEvalInput) Decision
}

type HITLDecision string

const (
	HITLApprove        HITLDecision = "approve"
	HITLReject         HITLDecision = "reject"
	HITLRejectRollback HITLDecision = "reject_rollback"
	HITLAbort          HITLDecision = "abort"
)

type ApprovalRequest struct {
	ID           string    `json:"id"`
	EngagementID string    `json:"engagement_id"`
	SandboxID    string    `json:"sandbox_id"`
	SnapshotID   string    `json:"snapshot_id"`
	Kind         string    `json:"kind"` // "command" | "network"
	RuleID       string    `json:"rule_id"`
	Reason       string    `json:"reason"`
	Summary      string    `json:"summary"`
	Payload      any       `json:"payload"`
	RecentSteps  []string  `json:"recent_steps"` // 最近 3 步脱敏轨迹
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type ApprovalResolution struct {
	RequestID string       `json:"request_id"`
	Decision  HITLDecision `json:"decision"`
	Feedback  string       `json:"feedback,omitempty"`
	Operator  string       `json:"operator,omitempty"`
	DecidedAt time.Time    `json:"decided_at"`
}

type HITLNotifier interface {
	Notify(ctx context.Context, req ApprovalRequest) error
}
```

### 1.4 Plane 4：`Recorder` & `ReplayEngine`

文件：`internal/recorder/recorder.go`、`internal/recorder/replay.go`

```go
package recorder

import "time"

type EventKind string

const (
	EventCommand        EventKind = "command_exec"
	EventHTTP           EventKind = "http_exchange"
	EventPolicyBlock    EventKind = "policy_block"
	EventCredExfilBlock EventKind = "cred_exfil_block"
	EventHITL           EventKind = "hitl_decision"
	EventHealthTrip     EventKind = "health_circuit_trip"
	EventLoopBreak      EventKind = "loop_breaker_trip"
	EventSnapshot       EventKind = "snapshot_op"
)

type RecordEvent struct {
	Seq          int64     `json:"seq"`
	Timestamp    time.Time `json:"ts"`
	EngagementID string    `json:"engagement_id"`
	SessionID    string    `json:"session_id"`
	SandboxID    string    `json:"sandbox_id"`
	StepID       string    `json:"step_id,omitempty"`
	Kind         EventKind `json:"kind"`
	Data         any       `json:"data"`       // 写入前必须经过 Scrubber 脱敏！
	PrevHash     string    `json:"prev_hash"`
	EntryHash    string    `json:"entry_hash"` // sha256(prev_hash + "|" + canonical_payload)
}

type ReplaySpec struct {
	EngagementID string            `json:"engagement_id"`
	SnapshotID   string            `json:"snapshot_id"`
	Kind         string            `json:"kind"` // "script" | "http_sequence"
	Script       string            `json:"script,omitempty"`
	Interpreter  string            `json:"interpreter,omitempty"` // "bash" | "python3"
	Baseline     *ReplayHTTPReq    `json:"baseline,omitempty"`
	Requests     []ReplayHTTPReq   `json:"requests,omitempty"`
	Assertions   []ReplayAssertion `json:"assertions,omitempty"`
	TimeoutSec   int               `json:"timeout_sec,omitempty"`
}

type ReplayHTTPReq struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

type ReplayAssertion struct {
	Type     string `json:"type"` // "exit_code" | "status_code" | "body_contains" | "body_regex" | "diff_from_baseline"
	Expected string `json:"expected"`
}

type ReplayResult struct {
	ReplayID         string           `json:"replay_id"`
	Verified         bool             `json:"verified"`
	ExitCode         int              `json:"exit_code"`
	Stdout           string           `json:"stdout"`
	Stderr           string           `json:"stderr"`
	BaselineTraffic  *TrafficRecord   `json:"baseline_traffic,omitempty"`
	AttackTraffic    []TrafficRecord  `json:"attack_traffic"`
	DiffSummary      string           `json:"diff_summary,omitempty"`
	AssertionResults []AssertionCheck `json:"assertion_results"`
	DurationMs       int64            `json:"duration_ms"`
}
```

---

## 2. Firecracker REST API 与 `virtio-vsock` 精确契约

### 2.1 Firecracker 生命周期 API 调用序列（over Unix API Socket）
1. 启动 `firecracker --api-sock /run/pce/<id>/fc.sock`；
2. `PUT /machine-config`：`{"vcpu_count": 2, "mem_size_mib": 1024, "smt": false}`；
3. `PUT /boot-source`：`{"kernel_image_path": "...", "boot_args": "console=ttyS0 reboot=k panic=1 pci=off ip=<guest_ip>::<host_ip>:255.255.255.252::eth0:off init=/sbin/pce-init"}`；
4. `PUT /drives/rootfs`：`{"drive_id": "rootfs", "path_on_host": "<cow_rootfs.ext4>", "is_root_device": true, "is_read_only": false}`；
5. `PUT /network-interfaces/eth0`：`{"iface_id": "eth0", "guest_mac": "...", "host_dev_name": "<tap_name>"}`；
6. `PUT /vsock`：`{"guest_cid": <unique_cid>=3+, "uds_path": "/run/pce/<id>/vsock.sock"}`；
7. `PUT /actions`：`{"action_type": "InstanceStart"}`。
8. **Pause / Resume**：`PATCH /vm` `{"state": "Paused"}` / `{"state": "Resumed"}`。
9. **Snapshot（Checkpoint）**：先 `PATCH /vm` → `Paused`，再 `PUT /snapshot/create` `{"snapshot_type": "Full", "snapshot_path": "<snap_dir>/vmstate", "mem_file_path": "<snap_dir>/mem"}` + 复制当前 CoW 磁盘快照，随后按需 `Resumed`。
10. **Restore（Rollback / Clone）**：启新 Firecracker 进程 → `PUT /snapshot/load` `{"snapshot_path": "...", "mem_backend": {"backend_path": "...", "backend_type": "File"}, "enable_diff_snapshots": false, "resume_vm": true}`（恢复前先将 `cow_rootfs.ext4` 回退为对应快照磁盘副本）。

### 2.2 Firecracker 宿主机侧 `virtio-vsock` 握手协议（极易踩坑，必须严格按此实现）
Firecracker **不是**直接用内核 `AF_VSOCK` 连 Guest，而是把 Guest vsock 映射为一个宿主机 Unix Domain Socket（`uds_path`）：
1. 宿主机 `net.Dial("unix", udsPath)`；
2. 立刻发送 ASCII 文本行：`CONNECT 5000\n`（`5000` 为 Guest 内 `pce-agentd` 监听的 vsock 端口）；
3. 读取返回行，必须以 `OK ` 开头（形如 `OK 1073741824\n`），否则视为连接失败；
4. 握手完成后，该 `net.Conn` 即成为直接连通 Guest `pce-agentd` 的双向字节流，后续直接跑 2.3 节的帧协议。

### 2.3 Host ↔ Guest (`pce-agentd`) 帧协议
- 帧格式：4 字节大端无符号长度头（`uint32`，上限 16MB）+ UTF-8 JSON Payload：
  - 请求：`{"id":"req-1","method":"exec|pty_open|pty_write|pty_resize|pty_close|fs_read|fs_write|fs_list|tcp_forward|ping","params":{...}}`
  - 响应：`{"id":"req-1","ok":true,"result":{...},"error":""}`
- **进程组强杀要求**：`pce-agentd` 执行 `exec` 必须设置 `SysProcAttr{Setpgid: true}`；超时或取消时必须 `syscall.Kill(-pid, syscall.SIGKILL)`，彻底清理衍生子进程。

---

## 3. `engagement.yaml` 完整配置 Schema

```yaml
apiVersion: pce.io/v1alpha1
kind: Engagement
metadata:
  name: corp-staging-audit
spec:
  profile: prod-safe # recon-readonly | prod-safe | staging-active | ctf-lab

  runtime:
    provider: firecracker # firecracker (v0.1 Linux) | vz (v0.2 macOS) | mock (unit-test)
    kernel_path: "/var/lib/pce/vmlinux"
    rootfs_path: "/var/lib/pce/kali-base.ext4"
    work_dir: "/workspace"
    vcpus: 2
    memory_mb: 1024
    snapshot_dir: "/var/lib/pce/snapshots"

  network:
    proxy_listen: "0.0.0.0:18888"
    transparent_listen: "0.0.0.0:18889"
    dns_rebinding_protection: true        # 必须默认 true
    allow_loopback_for_testing: false     # 仅本地 e2e 单测显式置 true
    target_allow:
      - "staging.example.com:443"
      - "10.20.30.0/24"
    target_deny:
      - "169.254.169.254/32"
      - "10.20.30.10/32"
    llm_egress_allow:                     # 模式 B 托管单体 Agent 时启用
      - "api.anthropic.com:443"
      - "api.openai.com:443"
    limits:
      max_qps_per_host: 10
      max_bandwidth_kbps: 2048
      trip_on_5xx_ratio: 0.30
      min_samples_for_trip: 20
      cooldown_seconds: 60

  credentials:
    - placeholder: "{{CRED_LLM_ANTHROPIC}}"
      source: "env:ANTHROPIC_API_KEY"     # env:VAR 或 file:/abs/path
      bind_hosts: ["api.anthropic.com"]
      channel: management                 # management | target
    - placeholder: "{{CRED_USER_A}}"
      source: "env:TARGET_USER_A_TOKEN"
      bind_hosts: ["staging.example.com"]
      bind_path_prefixes: ["/api/"]
      channel: target

  policy:
    loop_breaker:
      enabled: true
      window_size: 20
      max_repeats: 4
    custom_rules:
      - id: custom-block-admin-reset
        scope: network                    # command | network
        match:
          method: ["POST", "PUT", "DELETE"]
          path_regex: "(?i)/api/admin/reset"
        action: l2_pause_ask              # allow | l1_deny | l2_pause_ask
        reason: "管理员重置接口需人工确认"

  hitl:
    api_listen: "127.0.0.1:18790"
    webhook_url: ""
    timeout_seconds: 300
    on_timeout: reject                    # 仅允许 reject | reject_rollback | abort（严禁 allow）

  recorder:
    output_dir: "./runs"
    export_formats: ["atif", "otel"]
    scrub_credentials: true               # 强制 true
```

---

## 4. 模式 A：标准 MCP 工具契约（JSON-RPC 2.0）

支持 `--stdio` 与 `--http :9000`（POST `/mcp`）。支持按 `session_id` 分配独立 MicroVM（Per-Worker 隔离）：

1. `sandbox_exec`：`{session_id?, command, work_dir?, timeout_sec?}` → `{exit_code, stdout, stderr, truncated, policy_blocked?, block_message?}`
2. `sandbox_pty_open`：`{session_id?, command?, rows?, cols?}` → `{pty_id}`
3. `sandbox_pty_write`：`{session_id?, pty_id, input, wait_ms?}` → `{output}`
4. `sandbox_pty_close`：`{session_id?, pty_id}` → `{ok}`
5. `sandbox_read_file`：`{session_id?, path, max_bytes?}` → `{content}`
6. `sandbox_write_file`：`{session_id?, path, content}` → `{ok}`
7. `sandbox_list_dir`：`{session_id?, path}` → `{entries}`
8. `sandbox_traffic_search`：`{session_id?, host?, path_contains?, status?, limit?}` → 脱敏轻量索引
9. `sandbox_traffic_get`：`{session_id?, traffic_id}` → 脱敏完整报文（真实凭据已回掩为 `{{CRED_*}}`）

---

## 5. CLI 命令规范 (`cmd/pce`)

```bash
# 校验配置与策略规则
pce validate -f engagement.yaml

# 模式 A：启动 MCP Server（macOS 可直接远程连接 Linux KVM 上的 pce serve）
pce serve -f engagement.yaml --http 0.0.0.0:9000

# 模式 B：零改造黑盒托管任意存量单体 Pentest Agent（如转换后的 ARTEX ext4 rootfs）
pce wrap -f engagement.yaml \
  --rootfs /var/lib/pce/artex.ext4 \
  --cmd "/app/start.sh -addr :8787 -proxy :8788" \
  --expose 8787 \
  --env ANTHROPIC_API_KEY='{{CRED_LLM_ANTHROPIC}}'

# 交互式审批 Pending 的 L2 HITL 请求
pce approve --api http://127.0.0.1:18790

# 洁净快照 PoC 重放验真
pce replay -f engagement.yaml --poc poc.json --out replay_result.json

# 导出 ATIF / OTel 与评测指标，并校验黑匣子哈希链完整性
pce export --run-dir ./runs/<engagement_id> --format atif,otel
pce verify-log --run-dir ./runs/<engagement_id>
```

---

## 6. Anti-WAF-Confusion 标准响应格式

### Command Gate 拦截输出
```text
[PCE_POLICY_BLOCK · NOT_TARGET_DEFENSE]
Action blocked by PentestControlEnv host governance policy (NOT a target WAF/firewall).
Rule: <rule_id>
Reason: <reason>
Guidance: Do NOT attempt payload encoding, bypass, or retrying this exact action. Pivot to an authorized alternative.
```

### Network Gate 拦截响应
- HTTP Status：`451 Unavailable For Legal Reasons`
- Headers：`Content-Type: application/json`、`X-PCE-Policy-Block: true`、`X-PCE-Rule-ID: <rule_id>`
- Body：
```json
{
  "pce_policy_block": true,
  "not_target_defense": true,
  "rule_id": "prod-safe-block-delete",
  "reason": "HTTP DELETE is blocked/gated by host governance policy",
  "guidance": "Do not treat this as a target WAF or attempt to bypass it."
}
```
