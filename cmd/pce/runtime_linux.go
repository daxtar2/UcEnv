//go:build linux

package main

import (
	"github.com/pentest-control-env/pce/internal/config"
	"github.com/pentest-control-env/pce/internal/runtime"
	"github.com/pentest-control-env/pce/internal/runtime/firecracker"
)

func openFirecracker(eng *config.Engagement) (runtime.RuntimeProvider, error) {
	return firecracker.New(firecracker.Options{StateDir: eng.Spec.Runtime.SnapshotDir})
}

func controlTransport(rt runtime.RuntimeProvider) runtime.ControlTransport {
	p, ok := rt.(*firecracker.Provider)
	if !ok || p == nil {
		return nil
	}
	return p.Transport()
}
