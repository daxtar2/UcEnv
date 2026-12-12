package firecracker

import "context"

// Options configures the Firecracker runtime.
// StartVM, when set, replaces the firecracker process launch. Tests use it to
// bind a mock API socket and a mock vsock Unix socket.
type Options struct {
	FirecrackerBin string
	StateDir       string
	StartVM        func(ctx context.Context, apiSock, vsockSock string) (stop func(), err error)
}
