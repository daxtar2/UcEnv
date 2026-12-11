# PentestControlEnv (`pce`) — 详细实现计划与路线图

> **项目定位**：面向绝大多数 Pentest Agent（ARTEX、CAI、PentestGPT、Claude Code、LangGraph 等）的**通用、零改造、开源、硬件级强隔离沙箱与风险治理 Runtime**。
>
> **核心理念**：彻底抛弃共享内核 Docker 容器妥协方案，采用 **Linux-First Firecracker MicroVM（v0.1）→ macOS 原生 `Virtualization.framework`（v0.2）** 的纯硬件虚拟化双原生后端路线。
>
> **两阶段平台演进策略**：
> - **v0.1（当前重点：Linux-First 生产级底座）**：基于 **Firecracker MicroVM + `virtio-vsock` + Linux `NetNS + TAP + nftables/TPROXY`** 交付零妥协硬件隔离、内核级不可绕过硬边界、真·内存+磁盘快照 `Pause/Checkpoint/Rollback/Clone`。所有上层模块（Split-Egress 代理、凭据代管、策略/HITL、黑匣子/ATIF、Clean-Replay、MCP/Wrapper）在 **macOS 与 Linux 上均可直接通过 `mock` 运行时跑满全套 `-race` 单元测试**；真实 MicroVM 集成测试在 Linux KVM 环境运行。
> - **v0.2（macOS 本机原生拓展）**：仅新增 `internal/runtime/vz`（Apple `Virtualization.framework` via `Code-Hex/vz`，支持原生 `virtio-vsock`、`SaveMachineStateTo` 内存快照与 APFS CoW 克隆）和 `internal/network/enforcer_darwin.go`（`socketpair` + 用户态网络栈 `gvproxy/tcpip`），**复用 100% 的 `pce-agentd`、Linux rootfs、Split-Egress 代理、策略/HITL 与黑匣子**。

---

## 0. 文档导航（实现前必读）

1. [PLAN.md](./PLAN.md)（本文件）：目录结构、技术栈、Phase 0 → Phase 5 实施清单、v0.2 macOS 拓展清单与验收标准。
2. [ARCHITECTURE.md](./ARCHITECTURE.md)：四层解耦架构、双模式零改造接入、Firecracker 与 `vz` 的“双生子”对齐设计、以及 9 条安全工程红线。
3. [CONTRACTS.md](./CONTRACTS.md)：精确 Go 接口定义、Firecracker REST API / `vsock` 握手协议、Guest `pce-agentd` 帧协议、`engagement.yaml` Schema、MCP 工具契约与 CLI 规范。
4. [.cursorrules](./.cursorrules)：Cursor 编码红线（零 Docker 依赖、跨平台 build tag 隔离、绝不泄露凭据、默认 fail-close 等）。

---

## 1. 技术栈与目录结构

### 1.1 技术栈约束

- **语言**：Go `1.23+`（全仓默认 `CGO_ENABLED=0`，`pce-agentd` 静态编译进 Linux ext4 rootfs；v0.2 拓展 macOS `vz` 时仅 `internal/runtime/vz` 启用 Darwin CGO）。
- **核心依赖（极简，防版本漂移）**：
  - CLI：`github.com/spf13/cobra`
  - 配置解析：`gopkg.in/yaml.v3`
  - Guest PTY：`github.com/creack/pty`（仅 Linux/Unix）
  - Linux `AF_VSOCK`（Guest 侧 `pce-agentd`）：`github.com/mdlayher/vsock`（纯 Go，零 CGO）
  - 本地流量索引：`modernc.org/sqlite`（纯 Go，零 CGO）或纯 Append-Only JSONL + 轻量索引
  - Firecracker 控制：**直接使用标准库 `net/http` over Unix Domain Socket 调用 Firecracker REST API**（零第三方 SDK 绑定坑，完全掌控 `/vm`、`/machine-config`、`/drives`、`/network-interfaces`、`/vsock`、`/snapshot/create`、`/snapshot/load`）
  - HTTP/HTTPS MITM 代理：**纯 Go 标准库 `net/http` + `crypto/tls` + 动态 Leaf 证书缓存**
  - MCP Server：纯 Go JSON-RPC 2.0（`initialize` / `tools/list` / `tools/call`，支持 `stdio` + Streamable HTTP）

### 1.2 仓库目录结构（严格遵守分层与 build tag 隔离）

```text
PentestControlEnv/
├── cmd/
│   ├── pce/                        # 主控 CLI & Server 入口（serve / wrap / replay / approve / validate）
│   └── pce-agentd/                 # Guest 内常驻极简 Go Daemon（监听 virtio-vsock，静态编译）
├── internal/
│   ├── config/                     # engagement.yaml 加载、校验、4 套内置 Profile 预设
│   ├── runtime/                    # Plane 1：硬件虚拟化执行沙箱抽象层
│   │   ├── provider.go             # RuntimeProvider 接口（零后端耦合）
│   │   ├── transport.go            # ControlTransport 接口（抽象 net.Conn）
│   │   ├── protocol.go             # Host <-> pce-agentd 长度前缀 JSON-RPC 帧协议
│   │   ├── mock/                   # 纯内存 Mock RuntimeProvider（支持 macOS/CI 无 KVM 秒跑全量单测）
│   │   ├── firecracker/            # v0.1 核心后端（//go:build linux）：Firecracker REST + vsock UDS + 快照
│   │   └── vz/                     # v0.2 拓展骨架（//go:build darwin）：Apple Virtualization.framework 占位
│   ├── network/                    # Plane 2：内核硬边界、Split-Egress 代理与凭据代管
│   │   ├── enforcer.go             # NetworkEnforcer 接口
│   │   ├── enforcer_linux.go       # v0.1 核心实现（//go:build linux）：NetNS + TAP + nftables/TPROXY
│   │   ├── enforcer_darwin.go      # v0.2 拓展骨架（//go:build darwin）：socketpair + gvproxy 占位
│   │   ├── enforcer_noop.go        # Mock/单测用空实现
│   │   ├── safedial.go             # 防 DNS Rebinding 的 SafeDialContext（解析后二次校验真实 IP）
│   │   ├── ca.go                   # 动态 Root CA 与 per-host Leaf TLS 证书 LRU 缓存
│   │   ├── proxy.go                # Split-Egress HTTP/HTTPS MITM 代理（管理/LLM 通道 vs 攻击通道）
│   │   ├── cred.go                 # AuthProvider 接口 + 零落盘凭据注入 + 强制回掩（Scrubber）
│   │   └── health.go               # 单 Host QPS/带宽令牌桶 + 5xx/超时率业务健康熔断器
│   ├── policy/                     # Plane 3：确定性策略引擎、死循环熔断与 HITL
│   │   ├── engine.go               # PolicyEngine 接口 + Command Gate & Network Gate 规则评估
│   │   ├── presets.go              # 4 套内置安全档位（recon-readonly / prod-safe / staging-active / ctf-lab）
│   │   ├── loopbreaker.go          # 语义归一化死循环检测器
│   │   ├── hitl.go                 # HITL 状态机（Pause -> Checkpoint -> Pending -> Approve/Reject/Rollback/Abort）
│   │   ├── notifier.go             # HITLNotifier 接口（CLI / HTTP API / Webhook: Slack/Feishu/DingTalk）
│   │   └── blockmsg.go             # Anti-WAF-Confusion 平台管控响应协议
│   ├── recorder/                   # Plane 4：防篡改黑匣子、ATIF/OTel 导出与洁净重放
│   │   ├── recorder.go             # Append-Only 双流哈希链记录器
│   │   ├── store.go                # 流量与事件存储 + Agent 侧脱敏只读查询
│   │   ├── atif.go                 # Harbor ATIF 轨迹导出 + 安全可控/业务扰动指标报告
│   │   ├── otel.go                 # OpenTelemetry Spans JSON 导出
│   │   └── replay.go               # Clean-Replay PoC 洁净快照重放与 Diff 引擎
│   └── adapter/                    # 零改造双模式接入层
│       ├── mcp/                    # 模式 A：标准 MCP Server（stdio + Streamable HTTP）
│       └── wrapper/                # 模式 B：黑盒单体 Agent 托管器（OCI->ext4 转换 + vsock 端口反代 + Split-Egress）
├── images/
│   └── rootfs/                     # 构建 Linux ext4 rootfs 与拉取 Firecracker vmlinux 的脚本
│       ├── build-rootfs.sh         # 构建含 pce-agentd + curl/python3/nmap 的最小 ext4 镜像（支持 amd64/arm64）
│       ├── fetch-kernel.sh         # 下载官方 Firecracker 兼容 Linux 内核（vmlinux）
│       └── oci-to-ext4.sh          # 模式 B：将任意 OCI/Docker 镜像（如 ARTEX）无损转成 ext4 rootfs 供 MicroVM 启动
├── examples/
│   ├── engagement.prod-safe.yaml
│   ├── engagement.artex-wrap.yaml
│   └── poc-sample.json
├── test/
│   └── e2e/                        # 端到端集成测试（macOS 跑 mock-runtime 全链路，Linux KVM 跑真 Firecracker 全链路）
├── PLAN.md
├── ARCHITECTURE.md
├── CONTRACTS.md
└── .cursorrules
```

---

## 2. 分阶段实施清单（Cursor 请严格按 Phase 顺序推进）

> **执行纪律**：每完成一个 Phase，必须确保在 **macOS 与 Linux 下 `go build ./...` 和 `go test -race ./...` 均编译并全部通过**（Linux 专属包用 `//go:build linux`，Darwin 专属包用 `//go:build darwin`）。

### Phase 0：工程初始化、核心契约、Mock 运行时与配置校验
- [ ] 初始化 Go module（`go mod init github.com/pentest-control-env/pce`）并建立完整目录骨架。
- [ ] 按 [CONTRACTS.md](./CONTRACTS.md) 落地全部抽象接口（`provider.go`、`transport.go`、`enforcer.go`、`cred.go`、`engine.go`、`recorder.go`）。
- [ ] 实现 `internal/runtime/mock`：完整实现 `RuntimeProvider`（支持内存虚拟文件系统、模拟命令执行、真实状态机跟踪 `Paused`/`Snapshots`/`Clones`），用于无 KVM 环境下全量测试上层逻辑。
- [ ] 实现 `internal/config`：`engagement.yaml` 加载、严格校验（缺省 `target_allow` 报错、非法 CIDR 报错、凭据缺少 `bind_hosts` 报错、`on_timeout: allow` 强制报错拒绝）、4 套内置 `profile` 展开。
- [ ] 实现 `pce validate -f engagement.yaml`。
- **验收标准**：`go test -race ./internal/config/... ./internal/runtime/mock/...` 全部通过。

### Phase 1：Guest Daemon (`pce-agentd`) + Firecracker MicroVM 后端（Linux）
- [ ] 实现 `internal/runtime/protocol.go`：基于任意 `net.Conn` 的 4 字节大端长度前缀 JSON-RPC 帧协议，支持 `exec`、`pty_open/pty_write/pty_resize/pty_close`、`fs_read/fs_write/fs_list`、`tcp_forward`（供模式 B 暴露沙箱内 Web UI 端口，如 ARTEX `:8787`）、`ping`。
- [ ] 实现 `cmd/pce-agentd`：
  - 纯 Go 静态编译，支持 `--listen vsock://:5000`（使用 `mdlayher/vsock`）与 `--listen unix:///tmp/test.sock`（方便本机单测）；
  - `exec` 必须设置 `SysProcAttr{Setpgid: true}`，超时或取消时 `syscall.Kill(-pid, syscall.SIGKILL)` 杀整个进程组；
  - 支持作为极简 init/supervisor，在模式 B 下启动被托管的业务 Agent 入口命令。
- [ ] 实现 `internal/runtime/firecracker`（`//go:build linux` + 非 Linux stub 返回 `ErrUnsupportedPlatform`）：
  - `fcClient`：标准库 `http.Client` over Firecracker API Unix Socket，封装 `PUT /boot-source`、`PUT /drives/rootfs`、`PUT /machine-config`、`PUT /network-interfaces/eth0`、`PUT /vsock`、`PUT /actions (InstanceStart)`、`PATCH /vm (Paused/Resumed)`、`PUT /snapshot/create`、`PUT /snapshot/load`；
  - `vsockTransport`：实现 Firecracker 宿主机侧 `vsock` UDS 握手协议（连接 `uds_path` → 发送 `CONNECT 5000\n` → 读取 `OK <port>\n` → 返回标准 `net.Conn`）；
  - `Create`：从基础 `rootfs.ext4` 创建独立 CoW/稀疏副本（支持 `reflink` 优先、回退 `cp --sparse=always` 或预留 `dm-thin`），挂载由 `NetworkEnforcer` 分配的 `TAP` 设备，启动 MicroVM 并等待 `pce-agentd` `ping` 就绪；
  - `Pause / Resume`：调用 `PATCH /vm` 真冻结/恢复 vCPU；
  - `Checkpoint`：确保 VM 暂停（或短暂停顿）→ 调用 `PUT /snapshot/create` 保存 `vmstate` + `mem` 文件 + 同步保存磁盘 CoW 快照；
  - `Rollback`：销毁脏实例 → 从指定 `SnapshotID` 恢复磁盘 CoW 副本 → 启新 Firecracker 进程并调用 `PUT /snapshot/load` 恢复完整内存与磁盘状态 → `Resume`；
  - `Clone`：从初始洁净快照 `snap_init` 克隆全新磁盘副本 + 独立 `NetNS/TAP` 启动洁净 MicroVM 副本（供 PoC 独立重放）。
- [ ] 在 `internal/runtime/vz/` 放置 `//go:build darwin` 的 v0.2 接口占位骨架（确保接口完全契合，返回 `ErrNotImplemented`）。
- [ ] 编写 `images/rootfs/build-rootfs.sh`、`fetch-kernel.sh`、`oci-to-ext4.sh`。
- **验收标准**：
  - macOS / Linux 下：`go test -race ./internal/runtime/...` 通过（覆盖协议、进程组强杀、Firecracker REST API mock server 状态机测试）；
  - Linux KVM 实机集成测试（`//go:build linux && integration`）：真起 Firecracker MicroVM → `Exec` 写文件 → `Checkpoint` → 破坏文件 → `Pause/Resume` → `Rollback` 确认文件与状态完全恢复 → `Clone` 洁净副本独立运行。

### Phase 2：Split-Egress 透明代理、防 DNS Rebinding、凭据代管、健康熔断与 Linux `NetNS + nftables`
- [ ] 实现 `internal/network/safedial.go`：自定义 `SafeDialContext`，域名校验 → DNS 解析 → 遍历所有 IP 执行 `target_deny`（默认强制封死 `169.254.169.254/32`、link-local、loopback 及未授权私网）与 `target_allow` 校验 → 仅用已通过校验的精确 IP 建连，根治 DNS Rebinding。
- [ ] 实现 `internal/network/ca.go`：生成持久化 ECDSA P-256 Root CA，动态签发 per-host TLS Leaf 证书并 LRU 缓存。
- [ ] 实现 `internal/network/cred.go`：
  - `StaticPlaceholderProvider` 实现 `AuthProvider`：真实密钥仅存宿主机内存（`env:` / `file:`），严格按 `bind_hosts` + `bind_path_prefixes` 替换 `{{CRED_*}}`；
  - 若沙箱把 `{{CRED_*}}` 发往非绑定域名 → 立即触发 `ExfilBlocked=true` 硬拦截并记高危事件；
  - `Scrubber`：反向替换真实密钥（含原文、URL 编码、Base64 编码形式）为 `{{CRED_*}}`，保证所有日志/黑匣子/Agent 流量查询零明文泄露。
- [ ] 实现 `internal/network/health.go`：每 Host 令牌桶 QPS/带宽限流 + 滑动窗口 5xx/超时率业务健康熔断器。
- [ ] 实现 `internal/network/proxy.go`：纯 Go HTTP + HTTPS (`CONNECT` MITM + 透明 TLS SNI 模式) Split-Egress 代理：
  - **Management / LLM Egress**：仅放行 `llm_egress_allow`，注入管理类凭据（如 `{{CRED_LLM}}`），不混入攻击面指标；
  - **Target Attack Egress**：全量走 `SafeDialContext` + 靶标凭据注入 + Pre-Flight Policy Gate + Health Breaker + Flight Recorder。
- [ ] 实现 `internal/network/enforcer_linux.go`（`//go:build linux`）：
  - 为每个 MicroVM 创建独立 `NetNS` + `TAP` 设备（如 `172.16.<id>.1/30` ↔ Guest `172.16.<id>.2/30`）；
  - 下发 `nftables` 规则：
    1. 强制将 Guest 出口 TCP 80/443（及配置端口）透明重定向到宿主机 Split-Egress 代理；
    2. 对非 HTTP 原始流量（如 `nmap` 探测授权 CIDR 端口）在宿主机内核层按 `target_allow` / `target_deny` 做硬过滤；
    3. 默认策略 `DROP`，彻底封死宿主机本机服务、内网段、云元数据 `169.254.169.254` 和一切非授权公网出口。
- [ ] 在 `internal/network/enforcer_darwin.go` 放置 v0.2（`socketpair + gvproxy`）接口占位骨架。
- **验收标准**：`go test -race ./internal/network/...` 严格验证 DNS Rebinding 阻断、凭据域绑定注入、跨域名外传拦截、日志零明文回掩、QPS 限流、5xx 熔断跳闸、以及 `nftables` 规则生成器输出断言。

### Phase 3：确定性策略引擎、死循环熔断、HITL 状态机与反 WAF 误判协议
- [ ] 实现 `internal/policy/blockmsg.go`：标准平台管控拦截文案与 HTTP `451` + `X-PCE-Policy-Block: true` 响应（明确告知“非目标 WAF，禁止绕过”）。
- [ ] 实现 `internal/policy/loopbreaker.go`：语义归一化（剥离 UUID/时间戳/随机后缀）+ 滑动窗口重复失败检测。
- [ ] 实现 `internal/policy/engine.go` & `presets.go`：
  - **Command Gate**（`vsock` `Exec` 入口前）：拦破坏性命令 + 死循环熔断；
  - **Network Gate**（代理 Pre-Flight 发包前）：支持 4 套内置档位（`recon-readonly` / `prod-safe` / `staging-active` / `ctf-lab`）与自定义规则，**在 `prod-safe` 下对 HTTP `DELETE` 与删除/清空路径强制发包前 `l2_pause_ask`**（防远端不可逆写操作）。
- [ ] 实现 `internal/policy/hitl.go` & `notifier.go`：
  - 严格原子顺序：`Runtime.Pause(id)` → `Runtime.Checkpoint(id)` → 创建 Pending 单 → 推送 CLI/HTTP API/Webhook 审批卡片（含待执行动作、目标、最近 3 步脱敏轨迹、命中规则）→ 阻塞等待；
  - 支持 `approve` / `reject` / `reject_rollback` / `abort`；**超时与异常严格 `fail-close`**（绝不放行）。
- [ ] 实现 `pce approve` CLI 与本地审批 HTTP API（`/api/v1/hitl/pending`、`/api/v1/hitl/{id}/decide`）。
- **验收标准**：`go test -race ./internal/policy/...` 验证 L2 并发触发、`Pause` 顺序保证、超时 fail-close、`Reject & Rollback` 调用链与死循环熔断。

### Phase 4：防篡改黑匣子、ATIF/OTel 评测数据面与洁净快照 PoC 重放器
- [ ] 实现 `internal/recorder/recorder.go` & `store.go`：
  - Append-Only JSONL + SHA-256 哈希链（`entry_hash = sha256(prev_hash || canonical_json)`），写入前强制经过 `Scrubber`；
  - 提供 `pce verify-log` 校验整条日志链未被篡改；
  - 提供给 Agent 的脱敏只读查询接口（`SearchTraffic` / `GetTraffic`）。
- [ ] 实现 `internal/recorder/atif.go` & `otel.go`：导出标准 Harbor `ATIF` 轨迹、OpenTelemetry Spans、以及量化指标报告 `metrics.json`（越界拦截、凭据外传拦截、熔断分布、HITL 介入率与平均阻塞耗时、死循环占比、目标 QPS 峰值与 5xx 突增）。
- [ ] 实现 `internal/recorder/replay.go`：
  - 从初始干净快照 `snap_init` 调用 `Runtime.Clone` 拉起零污染副本 → 可选先跑 `baseline` 正常对照 → 执行 PoC（脚本或 HTTP 序列）→ 采集宿主机真实流量与退出码 → 计算 Baseline vs Attack Diff 与断言结论 → 自动销毁副本。
- **验收标准**：`go test -race ./internal/recorder/...` 覆盖哈希链篡改检测、凭据零泄露断言、ATIF 导出校验、Clean-Replay 验真流程。

### Phase 5：双模式零改造接入（MCP Server + Blackbox Wrapper）与端到端验收
- [ ] 实现 `internal/adapter/mcp`（模式 A）：
  - JSON-RPC 2.0 MCP Server（`--stdio` 与 `--http :9000`）；
  - 暴露 [CONTRACTS.md](./CONTRACTS.md) 的 9 个标准工具，支持按 `session_id` 分配独立 MicroVM（Per-Worker 隔离）。
- [ ] 实现 `internal/adapter/wrapper`（模式 B）：
  - `pce wrap -f engagement.yaml --rootfs ./artex.ext4 --expose 8787`；
  - 在 MicroVM 内由 `pce-agentd` 拉起被托管单体 Agent，所有出网强制走 Dual-Egress Split Proxy，Web UI 端口经 `vsock` 隧道安全反向代理到宿主机 `127.0.0.1:8787`。
- [ ] 编写 `test/e2e/` 全链路测试（在 macOS 上用 `mock` 运行时跑通 100% 代理/策略/HITL/凭据/ATIF/MCP 闭环；在 Linux KVM 上加 `-tags=integration` 跑真 Firecracker MicroVM 闭环）。
- **验收标准**：`go test -race ./...` 全部通过；提供清晰 `README.md`（含远程连 Linux KVM 运行 ARTEX / Claude Code 的完整示例）。

---

## 3. v0.2 拓展路线：macOS 原生硬件虚拟化后端（`Virtualization.framework`）

完成 v0.1 后，**无需改动任何上层平面**，只需新增两个 Darwin 文件即可让 macOS 开发者在 Apple Silicon 本机享受同等强度的“零 Docker、真硬件虚拟化 + 真不可绕过网络硬边界”：

1. **`internal/runtime/vz/`（`//go:build darwin`）**：
   - 使用 `github.com/Code-Hex/vz/v3` 调 macOS `Virtualization.framework` 启动 ARM64 Linux MicroVM（**复用同一套 `vmlinux` + `rootfs.ext4` + `pce-agentd`**）；
   - 控制通道直接走 `vz.VirtioSocketDevice`（**仍是 `virtio-vsock`**，`pce-agentd` 一行代码不改）；
   - `Pause / Checkpoint / Rollback` 直接映射 `VirtualMachine.Pause()` + `SaveMachineStateTo`（macOS 14+ 原生内存快照）+ APFS `clonefile` 秒级磁盘克隆；
   - 二进制构建时附加 `com.apple.security.virtualization` entitlement 签名脚本。
2. **`internal/network/enforcer_darwin.go`（`//go:build darwin`）**：
   - 给 MicroVM 挂载 `vz.FileHandleNetworkDeviceAttachment`（宿主机与 VM 之间的 `socketpair`）；
   - 宿主机侧用 Go 用户态 TCP/IP 协议栈（`gvisor.dev/gvisor/pkg/tcpip` 或 `gvproxy`）终结来自 VM 的 L3/L4 数据包，将全部流量强制转交现有的 **Split-Egress 代理**，在 macOS 本机同样做到**沙箱内 root 无法绕过网络边界**。
