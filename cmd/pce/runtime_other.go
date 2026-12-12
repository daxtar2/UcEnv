//go:build !linux

package main

import (
	"github.com/pentest-control-env/pce/internal/config"
	"github.com/pentest-control-env/pce/internal/runtime"
)

func openFirecracker(eng *config.Engagement) (runtime.RuntimeProvider, error) {
	return nil, runtime.ErrUnsupportedPlatform
}

func controlTransport(rt runtime.RuntimeProvider) runtime.ControlTransport {
	return nil
}
