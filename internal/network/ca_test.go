package network

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestCAPersistsAndCachesLeaves(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := ca.Validate(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", info.Mode().Perm())
	}
	again, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !ca.cert.Equal(again.cert) {
		t.Fatal("reloaded CA certificate differs")
	}
	leaf, err := ca.Leaf("staging.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if ca.CacheLen() != 1 {
		t.Fatalf("cache %d", ca.CacheLen())
	}
	leaf2, err := ca.Leaf("staging.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Certificate[0] == nil || len(leaf2.Certificate) == 0 || string(leaf.Certificate[0]) != string(leaf2.Certificate[0]) {
		t.Fatal("leaf was not cached")
	}
	parsed, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if parsed.DNSNames[0] != "staging.example.com" {
		t.Fatalf("dns %v", parsed.DNSNames)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.CertificatePEM())
	if _, err := parsed.Verify(x509.VerifyOptions{Roots: pool, DNSName: "staging.example.com", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatal(err)
	}
	_ = tls.Certificate{}
}

func TestCALeafConcurrent(t *testing.T) {
	ca, _, _, err := generateCA()
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			host := "h.example"
			if i%2 == 0 {
				host = "other.example"
			}
			if _, err := ca.Leaf(host); err != nil {
				t.Errorf("leaf %v", err)
			}
		}(i)
	}
	wg.Wait()
	if ca.CacheLen() != 2 {
		t.Fatalf("cache %d", ca.CacheLen())
	}
}
