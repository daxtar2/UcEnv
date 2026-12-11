# PentestControlEnv (`pce`) — 系统架构与安全工程要点

本文档定义系统的四层解耦架构、零改造双模式接入方案、**Linux Firecracker（v0.1）与 macOS `Virtualization.framework`（v0.2）的“双生子”对齐架构**，以及 9 条不可妥协的安全工程红线。

---

## 1. 架构总览：零 Docker 妥协的“一核双模”硬件隔离平台

对于面向真实业务的 Pentest Agent，共享内核容器（Docker）无法同时满足「给足 `CAP_NET_RAW/ADMIN` 跑渗透工具」与「防内核逃逸、硬网络拦截、真内存快照」的硬性要求。本系统彻底基于 **硬件虚拟化 MicroVM + 宿主机零信任控制面** 构建：

```text
+-----------------------------------------------------------------------+
|                       宿主机可信控制面 (Host)                          |
|                                                                       |
|  [Mode A: MCP Server]             [Mode B: Blackbox Wrapper]          |
|   (Claude / CAI / ARTEX-MCP)       (原版 ARTEX / PentestGPT 镜像)      |
|           |                                   |                       |
|           v                                   v                       |
|  +-----------------------------------------------------------------+  |
|  |   Plane 3: Policy Engine · Loop Breaker · HITL State Machine    |  |
|  +-----------------------------------------------------------------+  |
|           | (Command Gate)                    ^ (Pre-Flight Gate)     |
|           v                                   |                       |
|  +-------------------------+    +----------------------------------+  |
|  | Plane 1:                |    | Plane 2: Split-Egress Gateway    |  |
|  | RuntimeProvider         |    | - SafeDial (Anti-DNS-Rebinding)  |  |
|  | - Firecracker (v0.1)    |    | - MITM CA & Zero-Disk Cred Proxy |  |
|  | - Apple vz (v0.2)       |    | - Host QPS / 5xx Health Breaker  |  |
|  | - Mock (Local UnitTest) |    +----------------------------------+  |
|  +-------------------------+                  ^                       |
|           | virtio-vsock                      | Linux: NetNS+TAP+nft  |
|           | (不走 TCP/IP 协议栈)              | macOS: socketpair+tcpip|
|  +-----------------------------------------------------------------+  |
|  | Plane 4: Flight Recorder (Hash-Chain + Scrubbing + ATIF/OTel)   |  |
|  |          & Clean-Replay PoC Verifier                            |  |
|  +-----------------------------------------------------------------+  |
+-----------|-----------------------------------|-----------------------+
            v                                   |
+-----------------------------------------------------------------------+
|                  硬件隔离 MicroVM 执行面 (Guest Linux)                 |
|  独立 Linux 内核 · 满血 CAP_NET_RAW/ADMIN · 完整渗透工具链              |
|  [pce-agentd (vsock:5000)] <-- exec / pty / fs / tcp_forward -->      |
|  * 沙箱内绝无真实 LLM Key、绝无真实靶标凭据、绝无数据库密钥              |
+-----------------------------------------------------------------------+
```

### 1.1 模式 A：Tool-Plane Mode（首选 · 强隔离 + Per-Worker 粒度）
- Agent 大脑（Planner、数据库、LLM Key）留在宿主机外部；
- Agent 通过标准 **MCP（stdio / Streamable HTTP）** 调用沙箱工具（支持远程连接部署在 Linux KVM 服务器上的 `pce serve`）；
- **隔离粒度**：按 `session_id`（Per-Worker / Per-Intent）动态从基础快照 `Clone` 独立 MicroVM；Worker A 触发 L2 `Pause` 或 `Rollback` 时，并发运行的 Worker B/C 完全不受影响。

### 1.2 模式 B：Workload-Wrapper Mode（黑盒托管 · 零改造跑任意单体 Agent）
- 适用于编排器与执行器强耦合的单体 Agent（如原版 ARTEX、PentestGPT、Kali Agent）；
- 通过 `images/rootfs/oci-to-ext4.sh` 将目标镜像转换为 `rootfs.ext4`，由 MicroVM 内的 `pce-agentd` 拉起并监管；
- 宿主机 **Dual-Egress Split Proxy** 将出网流量强制切分：
  1. **Management / LLM Egress**：仅白名单放行配置的 LLM API 域名，并在宿主机侧把 `{{CRED_LLM}}` 替换为真 Key（沙箱内看不到真实 LLM Key，防靶机 Prompt Injection 反杀盗 Key）；
  2. **Target Attack Egress**：其余流量全部强制经过 Scope 白名单、靶标凭据注入、Pre-Flight 策略、健康熔断与黑匣子录包；
  3. **UI 安全暴露**：通过 `pce-agentd` 的 `vsock` `tcp_forward` 通道将沙箱内 Web UI（如 ARTEX `:8787`）反向代理到宿主机 `127.0.0.1:8787`，无需放宽宿主机入向防火墙。

---

## 2. Linux Firecracker（v0.1）与 macOS `vz`（v0.2）的“双生子”对齐设计

之所以优先走 **Linux Firecracker（v0.1）** 再扩展 **macOS `Virtualization.framework`（v0.2）**，是因为两者在底层机制上是天然的**结构双生子**，上层零返工：

| 抽象平面 | v0.1：Linux Firecracker（生产主力） | v0.2：macOS `Virtualization.framework` (`vz`) | 复用率 |
| --- | --- | --- | --- |
| **硬件隔离底座** | Linux KVM + Firecracker MicroVM | Apple Hypervisor.framework (`Code-Hex/vz`) | 接口 100% 统一 |
| **Guest 镜像与内核** | Linux `vmlinux` + `rootfs.ext4` + `pce-agentd` | **同一套** ARM64 Linux `vmlinux` + `rootfs.ext4` + `pce-agentd` | **100% 复用** |
| **控制面通信 (`ControlTransport`)** | **`virtio-vsock`**（Firecracker 宿主机 UDS + `CONNECT <port>\n` 握手） | **`virtio-vsock`**（`vz.VirtioSocketDevice`） | **Guest 侧 100% 复用** |
| **硬网络边界 (`NetworkEnforcer`)** | `NetNS + TAP + nftables/TPROXY` 强制引流至宿主机 Split-Egress 代理 | `FileHandleNetworkDeviceAttachment` (`socketpair`) + Go 用户态 TCP/IP 栈 (`gvisor/tcpip` / `gvproxy`) 引流至**同一代理** | **代理内核 100% 复用** |
| **原子冻结与真快照** | Firecracker `PATCH /vm` + `/snapshot/create` & `/snapshot/load` + CoW 磁盘 | `vz` `Pause()` + `SaveMachineStateTo`（macOS 14+）+ APFS `clonefile` | **HITL/Replay 100% 复用** |

> **v0.1 macOS 本地开发策略**：在 Mac 上编写和验证 85% 的纯 Go 核心逻辑（Config、Proxy、SafeDial、Cred、Policy、HITL、Recorder、ATIF、MCP、Replay）时，直接用 `internal/runtime/mock` 跑 `go test -race ./...`；真实 MicroVM + `nftables` 集成测试在 Linux KVM 机器运行（代码通过 `//go:build linux` 严格隔离，确保 macOS 本地编译永远不报错）。

---

## 3. Linux 宿主机侧网络硬边界流向（v0.1 关键细节）

在 Linux 上，绝不能依赖沙箱内 `HTTP_PROXY` 环境变量做安全边界。每个 MicroVM 在宿主机拥有独立 `NetNS + TAP`：

1. **默认全拒绝（Default Drop）**：宿主机 `nftables` 表默认丢弃来自该 TAP 的所有转发与本机访问流量，**明确封死宿主机 loopback、RFC1918 内网（除非在 `target_allow` 中显式放行）与 `169.254.169.254`**。
2. **HTTP/HTTPS 强制透明引流**：发往授权端口（默认 80/443 及自定义端口）的 TCP 流量由 `nftables` `REDIRECT`/`TPROXY` 强制送入宿主机 Split-Egress 代理，同时提供显式代理监听端口兼容需要显式代理的工具。
3. **非 HTTP 渗透流量（L3/L4）内核硬过滤**：`nmap` SYN 扫描、ICMP、原始 TCP/UDP 探测仅允许流向 `target_allow` 中显式声明的 CIDR/端口，且受 `nftables` 速率限制（防发包风暴）；越界包直接在宿主机内核层丢弃并记录日志。
4. **控制面物理独立**：即使熔断器瞬间把该 VM 的 `TAP` 链路彻底 `DOWN` 掉或沙箱内 root 清空路由表，宿主机依然通过 **`virtio-vsock`** 保有对 `pce-agentd` 和 MicroVM 100% 的控制权。

---

## 4. 九条不可妥协的安全工程不变量（实现红线）

### 不变量 1：防 DNS Rebinding（解析后真实 IP 二次校验）
- 宿主机代理所有外连必须走 `network.SafeDialContext`：
  1. 校验目标 Host 命中 `target_allow` 或 `llm_egress_allow`；
  2. 解析出真实 IP 后逐个校验：命中 `target_deny`（默认强制包含 `169.254.169.254/32`、`fe80::/10`、`127.0.0.0/8`、`::1/128` 及未授权私网）立即拒绝；
  3. **直接使用通过校验的具体 IP 建连**，彻底杜绝 TOCTOU DNS Rebinding。

### 不变量 2：零落盘凭据注入 + 跨域名外传硬拦截 + 强制回掩（Scrubbing）
- 真实靶标凭据与 LLM Key 仅存在宿主机内存，沙箱中只放占位符 `{{CRED_*}}`；
- 代理检测到 `{{CRED_*}}` 发往**非 `bind_hosts` 目标**时，必须**立即硬拦截（`cred_exfil_block`）**并记高危告警；
- 写入日志、黑匣子、ATIF/OTel 导出和 Agent 流量查询返回前，必须经 `Scrubber` 将所有已知真实密钥（含原文、URL 编码、Base64 编码）反向替换回 `{{CRED_*}}`。

### 不变量 3：远端不可逆写操作必须 Pre-Flight 拦截（而非事后 Rollback）
- MicroVM 快照回滚只能还原沙箱本地状态，无法撤回线上业务已被执行的写操作；
- `recon-readonly` 下所有非 `GET/HEAD/OPTIONS` 直接 `l1_deny`；
- `prod-safe` 下 HTTP `DELETE` 与删除/清空路径（`/(delete|remove|unlink|erase|destroy|clear|wipe|purge|truncate|factory[-_]reset)`）必须在宿主机代理 **发包前（Pre-Flight）** 触发 `l2_pause_ask` 冻结等待人工审批。

### 不变量 4：Anti-WAF-Confusion（防 Agent 把平台拦截当目标 WAF 狂绕过）
- Command Gate 拦截统一返回 `[PCE_POLICY_BLOCK · NOT_TARGET_DEFENSE]` 前缀；
- Network Gate 拦截统一返回 HTTP `451` + Header `X-PCE-Policy-Block: true` + JSON 声明非目标 WAF、禁止重试/绕过。

### 不变量 5：全链路默认 Fail-Close
- 配置错误、规则异常、HITL 审批超时、通知通道不可达，默认动作一律为拒绝（`l1_deny` / `reject`），严禁静默放行；
- L2 审批必须严格按 `Pause -> Checkpoint -> Notify & Wait -> (Resume | Rollback | Abort)` 顺序执行。

### 不变量 6：语义归一化死循环熔断（Loop Breaker）
- 剥离命令/URL 中的 UUID、时间戳、随机文件名后计算归一化签名；滑动窗口内连续无效重复命中阈值自动触发 L1 熔断，强制引导 Agent 切换方向。

### 不变量 7：目标业务健康守护（QPS + 5xx/超时熔断）
- 单 Host 令牌桶限速 + 滑动窗口 5xx/超时率统计；异常飙升时熔断器自动跳闸进入冷却期，防打挂真实业务，并将扰动指标写入评测输出。

### 不变量 8：不可篡改黑匣子哈希链
- 所有事件（命令、HTTP 流量、策略拦截、凭据外传拦截、HITL、健康熔断、快照操作）按统一 `seq` 写入宿主机只追加 JSONL，形成 `entry_hash = sha256(prev_hash || canonical_json)` 哈希链，供 `pce verify-log` 审计验真。

### 不变量 9：统一文件系统视图、完整 PTY 与进程组强杀
- `Exec`、`OpenPTY`、`ReadFile`、`WriteFile`、`ListDir` 全部经 `virtio-vsock` 落到 Guest 内 `pce-agentd`，杜绝宿主机/沙箱文件系统分裂；
- `pce-agentd` 执行命令必须 `Setpgid: true`，超时或取消时 `Kill(-pid, SIGKILL)` 杀净整个进程组。

---

## 5. 洁净快照 PoC 重放工作流（Clean-Replay Verifier）

1. 沙箱启动并就绪后自动创建初始洁净基线快照 `snap_init`；
2. 收到任意上游 Agent 提交的 `ReplaySpec`（脚本或标准化 HTTP 序列 + 可选 Baseline 对照请求 + 断言）；
3. `ReplayEngine` 调用 `Runtime.Clone(snap_init)` 拉起全新无污染 MicroVM 副本 → 先发 Baseline（如有）→ 执行 PoC → 采集宿主机 Ground-Truth 流量与退出码 → 计算 Baseline vs Attack 结构化 Diff 与断言结果 → 销毁临时副本，输出不可伪造的 `ReplayResult`。
