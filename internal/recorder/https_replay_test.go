package recorder

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/pentest-control-env/pce/internal/network"
)

func TestHTTPSReplayTrustsProxyCA(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			http.Error(w, "expected tls", http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, "verified-https")
	}))
	defer up.Close()
	_, port, err := net.SplitHostPort(up.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ca, err := network.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	proxy := &network.Proxy{
		CA: ca,
		Target: &network.SafeDialer{
			TargetAllow:             []string{"127.0.0.1"},
			Channel:                 "target",
			AllowLoopbackForTesting: true,
		},
		UpstreamTLS: func(string) *tls.Config {
			return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
		},
	}
	spec := ReplaySpec{
		EngagementID: "eng",
		SnapshotID:   "snap-1",
		Kind:         "http_sequence",
		Baseline:     &ReplayHTTPReq{Method: "GET", URL: "https://127.0.0.1:" + port + "/"},
		Requests:     []ReplayHTTPReq{{Method: "GET", URL: "https://127.0.0.1:" + port + "/"}},
		Assertions: []ReplayAssertion{
			{Type: "status_code", Expected: "200"},
			{Type: "body_contains", Expected: "verified-https"},
		},
		TimeoutSec: 10,
	}
	res, err := RunReplay(context.Background(), &fakeClone{}, spec, nil, &ReplayVia{Proxy: proxy})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Verified || res.BaselineTraffic == nil || res.BaselineTraffic.Status != 200 {
		t.Fatalf("verified=%v baseline=%+v stderr=%s", res.Verified, res.BaselineTraffic, res.Stderr)
	}
	if len(res.AttackTraffic) != 1 || res.AttackTraffic[0].Status != 200 {
		t.Fatalf("attack %+v stderr %s", res.AttackTraffic, res.Stderr)
	}

	untrusted, err := RunReplay(context.Background(), &fakeClone{}, spec, nil, &ReplayVia{Proxy: onlyHTTP{proxy}})
	if err != nil {
		t.Fatal(err)
	}
	if untrusted.Verified || untrusted.BaselineTraffic != nil {
		t.Fatalf("https replay without the CA should fail verification: %+v stderr %s", untrusted.BaselineTraffic, untrusted.Stderr)
	}
}

type onlyHTTP struct{ http.Handler }

func (onlyHTTP) CACertPEM() []byte { return nil }
