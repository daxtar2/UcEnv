//go:build !darwin

package vz

import (
	"context"
	"errors"
	"testing"

	"github.com/pentest-control-env/pce/internal/runtime"
)

func TestUnsupportedOnThisOS(t *testing.T) {
	p := New()
	if p.Name() != "vz" {
		t.Fatal(p.Name())
	}
	_, err := p.Create(context.Background(), runtime.SandboxSpec{})
	if !errors.Is(err, runtime.ErrUnsupportedPlatform) {
		t.Fatalf("create %v", err)
	}
	if err := p.Pause(context.Background(), "sb"); !errors.Is(err, runtime.ErrUnsupportedPlatform) {
		t.Fatalf("pause %v", err)
	}
}
