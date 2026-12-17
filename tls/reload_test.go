package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writePair writes a self-signed pair for cn and returns the paths.
func writePair(t *testing.T, dir, cn string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, cn+".pem")
	keyPath := filepath.Join(dir, cn+"-key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func leafCN(t *testing.T, c *tls.Certificate) string {
	t.Helper()
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf.Subject.CommonName
}

// A renewal must be picked up without a restart.
func TestReloaderPicksUpReplacedCertificate(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writePair(t, dir, "first.example")

	r, err := NewReloader(certPath, keyPath)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	got, err := r.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if cn := leafCN(t, got); cn != "first.example" {
		t.Fatalf("cn = %q", cn)
	}

	time.Sleep(1100 * time.Millisecond)
	newCert, newKey := writePair(t, dir, "second.example")
	if err := os.Rename(newCert, certPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(newKey, keyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(certPath, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}

	got, err = r.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("get after renewal: %v", err)
	}
	if cn := leafCN(t, got); cn != "second.example" {
		t.Fatalf("did not reload, cn = %q", cn)
	}
}

func TestReloaderFailsOnMissingPair(t *testing.T) {
	if _, err := NewReloader(filepath.Join(t.TempDir(), "nope.pem"), "nope-key.pem"); err == nil {
		t.Fatal("expected an error for a missing certificate")
	}
}

// A half-written pair mid-renewal must not take the listener down.
func TestReloaderKeepsServingOnBrokenRenewal(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writePair(t, dir, "stable.example")

	r, err := NewReloader(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	if err := os.WriteFile(certPath, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(certPath, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	got, err := r.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if cn := leafCN(t, got); cn != "stable.example" {
		t.Fatalf("served %q instead of the last good pair", cn)
	}
}
