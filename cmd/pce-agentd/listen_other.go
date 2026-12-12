//go:build !linux

package main

import (
	"fmt"
	"net"
)

func listenVsock(port uint32) (net.Listener, error) {
	return nil, fmt.Errorf("vsock listen is unsupported on this OS (port %d)", port)
}
