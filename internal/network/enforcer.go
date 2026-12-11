package network

import (
	"context"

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
