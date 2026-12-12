package main

import (
	"fmt"

	"github.com/pentest-control-env/pce/internal/config"
	"github.com/pentest-control-env/pce/internal/runtime"
	"github.com/pentest-control-env/pce/internal/runtime/mock"
)

func openRuntime(eng *config.Engagement) (runtime.RuntimeProvider, error) {
	switch eng.Spec.Runtime.Provider {
	case config.ProviderMock:
		return mock.New(), nil
	case config.ProviderFirecracker:
		return openFirecracker(eng)
	case config.ProviderVZ:
		return nil, runtime.ErrNotImplemented
	default:
		return nil, fmt.Errorf("unknown runtime provider %q", eng.Spec.Runtime.Provider)
	}
}
