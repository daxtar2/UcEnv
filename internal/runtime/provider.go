package runtime

import (
	"context"
	"errors"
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
	TapName   string // Linux TAP 设备名，如 tap-pce01
	NetNS     string // Linux NetNS 路径/名称
	GuestIP   string // 如 172.16.10.2/30
	HostIP    string // 如 172.16.10.1/30
	GuestMAC  string // 固定分配 MAC
	ProxyAddr string // Guest 访问宿主机代理的地址，如 http://172.16.10.1:18888
	SocketFD  int    // v0.2 macOS vz FileHandleNetworkDeviceAttachment 预留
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
