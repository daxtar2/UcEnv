package network

import (
	"bytes"
	"context"
	"net/http"
	"testing"

	"github.com/pentest-control-env/pce/internal/runtime"
)

type fakeEnforcer struct{}

func (fakeEnforcer) Setup(ctx context.Context, cfg SandboxNetConfig) (*runtime.NetDeviceSpec, error) {
	return &runtime.NetDeviceSpec{TapName: "tap-" + cfg.SandboxID, ProxyAddr: "http://127.0.0.1"}, nil
}

func (fakeEnforcer) Teardown(ctx context.Context, sandboxID string) error { return nil }

type fakeAuth struct{}

func (fakeAuth) InjectRequest(req *http.Request, body []byte) ([]byte, InjectResult, error) {
	return body, InjectResult{InjectedNames: []string{"{{CRED_USER_A}}"}}, nil
}

func (fakeAuth) Scrub(input string) string { return input }

func (fakeAuth) ScrubBytes(input []byte) []byte { return input }

func TestInterfacesMatchContract(t *testing.T) {
	var enf NetworkEnforcer = fakeEnforcer{}
	spec, err := enf.Setup(context.Background(), SandboxNetConfig{
		SandboxID:        "sb",
		ProxyPort:        18888,
		TransparentPort:  18889,
		TargetAllowCIDRs: []string{"10.0.0.0/8"},
		TargetDenyCIDRs:  []string{"169.254.169.254/32"},
		ExposePorts:      []int{8787},
	})
	if err != nil || spec.TapName != "tap-sb" {
		t.Fatalf("%+v %v", spec, err)
	}
	if err := enf.Teardown(context.Background(), "sb"); err != nil {
		t.Fatal(err)
	}
	var auth AuthProvider = fakeAuth{}
	req, err := http.NewRequest(http.MethodGet, "https://staging.example.com/api", nil)
	if err != nil {
		t.Fatal(err)
	}
	body, res, err := auth.InjectRequest(req, []byte("token"))
	if err != nil || res.ExfilBlocked || len(res.InjectedNames) != 1 || !bytes.Equal(body, []byte("token")) {
		t.Fatalf("%s %+v %v", body, res, err)
	}
	if auth.Scrub("secret") != "secret" || string(auth.ScrubBytes([]byte("secret"))) != "secret" {
		t.Fatal("scrub")
	}
}
