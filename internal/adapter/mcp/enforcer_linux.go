//go:build linux

package mcp

import "github.com/pentest-control-env/pce/internal/network"

func newEnforcer(provider string) network.NetworkEnforcer {
	if provider != "firecracker" {
		return nil
	}
	return &network.LinuxEnforcer{}
}
