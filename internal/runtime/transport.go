package runtime

import (
	"context"
	"net"
)

// ControlTransport 抽象宿主机到 Guest pce-agentd 的连接：
// - Linux Firecracker: 连接 Firecracker vsock UDS 并执行 "CONNECT <port>\n" 握手
// - macOS vz (v0.2):   调用 vz.VirtioSocketDevice.Connect(port)
// - Mock/UnitTest:     net.Pipe 或 Unix Domain Socket
type ControlTransport interface {
	Dial(ctx context.Context, id SandboxID, guestPort uint32) (net.Conn, error)
}
