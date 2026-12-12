package main

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

func listenSpec(spec string) (net.Listener, error) {
	switch {
	case strings.HasPrefix(spec, "unix://"):
		path := strings.TrimPrefix(spec, "unix://")
		if path == "" {
			return nil, fmt.Errorf("unix listen path is empty")
		}
		_ = os.Remove(path)
		return net.Listen("unix", path)
	case strings.HasPrefix(spec, "vsock://"):
		port, err := parseVsockPort(spec)
		if err != nil {
			return nil, err
		}
		return listenVsock(port)
	default:
		return nil, fmt.Errorf("unsupported listen spec %q", spec)
	}
}

func parseVsockPort(spec string) (uint32, error) {
	rest := strings.TrimPrefix(spec, "vsock://")
	rest = strings.TrimPrefix(rest, ":")
	if rest == "" {
		return 0, fmt.Errorf("vsock port is empty")
	}
	n, err := strconv.ParseUint(rest, 10, 32)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("invalid vsock port %q", rest)
	}
	return uint32(n), nil
}
