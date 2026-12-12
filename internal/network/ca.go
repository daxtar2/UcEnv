package network

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const defaultLeafCache = 128

// CA is an ECDSA P-256 root used to mint per-host MITM leaves.
type CA struct {
	cert  *x509.Certificate
	key   *ecdsa.PrivateKey
	cache *leafCache
}

type leafCache struct {
	mu    sync.Mutex
	cap   int
	order []string
	items map[string]tls.Certificate
}

// LoadOrCreateCA reads a PEM CA from dir, or generates and persists a new one.
// The private key stays on the host filesystem with mode 0600 and is never logged.
func LoadOrCreateCA(dir string) (*CA, error) {
	if dir == "" {
		return nil, errors.New("ca: directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	if certErr == nil && keyErr == nil {
		return parseCA(certPEM, keyPEM)
	}
	if (certErr != nil && !errors.Is(certErr, os.ErrNotExist)) || (keyErr != nil && !errors.Is(keyErr, os.ErrNotExist)) {
		if certErr != nil && !errors.Is(certErr, os.ErrNotExist) {
			return nil, certErr
		}
		return nil, keyErr
	}
	ca, certPEM, keyPEM, err := generateCA()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, err
	}
	return ca, nil
}

func generateCA() (*CA, []byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "PentestControlEnv Root CA", Organization: []string{"PentestControlEnv"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	ca := &CA{cert: cert, key: key, cache: newLeafCache(defaultLeafCache)}
	if err := ca.Validate(); err != nil {
		return nil, nil, nil, err
	}
	return ca, certPEM, keyPEM, nil
}

func parseCA(certPEM, keyPEM []byte) (*CA, error) {
	cb, _ := pem.Decode(certPEM)
	if cb == nil {
		return nil, errors.New("ca: invalid certificate pem")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, errors.New("ca: invalid key pem")
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	if key.Curve != elliptic.P256() {
		return nil, errors.New("ca: root key must be ECDSA P-256")
	}
	ca := &CA{cert: cert, key: key, cache: newLeafCache(defaultLeafCache)}
	if err := ca.Validate(); err != nil {
		return nil, err
	}
	return ca, nil
}

// CertificatePEM returns the public root certificate.
func (c *CA) CertificatePEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw})
}

// Leaf returns a cached server certificate for host.
func (c *CA) Leaf(host string) (tls.Certificate, error) {
	if host == "" {
		return tls.Certificate{}, errors.New("ca: host is required")
	}
	if cert, ok := c.cache.get(host); ok {
		return cert, nil
	}
	cert, err := c.mint(host)
	if err != nil {
		return tls.Certificate{}, err
	}
	c.cache.put(host, cert)
	return cert, nil
}

func (c *CA) mint(host string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return tls.X509KeyPair(certPEM, keyPEM)
}

func newLeafCache(cap int) *leafCache {
	if cap < 1 {
		cap = defaultLeafCache
	}
	return &leafCache{cap: cap, items: map[string]tls.Certificate{}}
}

func (c *leafCache) get(host string) (tls.Certificate, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cert, ok := c.items[host]
	if !ok {
		return tls.Certificate{}, false
	}
	c.touch(host)
	return cert, true
}

func (c *leafCache) put(host string, cert tls.Certificate) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.items[host]; ok {
		c.items[host] = cert
		c.touch(host)
		return
	}
	if len(c.items) >= c.cap {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.items, oldest)
	}
	c.items[host] = cert
	c.order = append(c.order, host)
}

func (c *leafCache) touch(host string) {
	for i, h := range c.order {
		if h == host {
			c.order = append(c.order[:i], c.order[i+1:]...)
			c.order = append(c.order, host)
			return
		}
	}
}

// CacheLen is the number of cached leaves. Tests use it.
func (c *CA) CacheLen() int {
	c.cache.mu.Lock()
	defer c.cache.mu.Unlock()
	return len(c.cache.items)
}

// ErrNotCA is returned when a persisted certificate is not a CA.
var ErrNotCA = errors.New("ca: certificate is not a CA")

// Validate confirms the loaded certificate is a CA.
func (c *CA) Validate() error {
	if c == nil || c.cert == nil || !c.cert.IsCA {
		return ErrNotCA
	}
	if err := c.cert.CheckSignatureFrom(c.cert); err != nil {
		return fmt.Errorf("ca: self-signature: %w", err)
	}
	return nil
}
