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

// mintPair mints a self-signed certificate for names and writes it to disk.
// A real file is used rather than an in-memory cert because the reloader's
// whole job is watching files.
func mintPair(t *testing.T, dir, label string, names ...string) Pair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	certFile := filepath.Join(dir, label+".pem")
	keyFile := filepath.Join(dir, label+"-key.pem")

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return Pair{CertFile: certFile, KeyFile: keyFile}
}

// namesOf reads the served certificate back to its DNS names, which is what a
// client would actually validate against.
func namesOf(t *testing.T, cert *tls.Certificate) []string {
	t.Helper()
	if cert == nil {
		t.Fatal("nil certificate")
	}
	return cert.Leaf.DNSNames
}

func hello(name string) *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{ServerName: name}
}

// Two campaigns on two domains get their own certificate from one listener.
func TestSNIPicksCertificatePerName(t *testing.T) {
	dir := t.TempDir()
	// The two campaign domains must be disjoint: a wildcard on one would
	// otherwise legitimately cover a single label of the other.
	a := mintPair(t, dir, "o365", "alpha.test", "*.alpha.test")
	b := mintPair(t, dir, "gsuite", "gsuite.beta.test", "*.gsuite.beta.test")

	r, err := NewReloaderPairs([]Pair{a, b})
	if err != nil {
		t.Fatalf("reloader: %v", err)
	}

	cases := []struct {
		sni  string
		want string
	}{
		{"login.alpha.test", "alpha.test"},
		{"alpha.test", "alpha.test"},
		{"gsuite.beta.test", "gsuite.beta.test"},
		{"accounts.gsuite.beta.test", "gsuite.beta.test"},
		{"mail.gsuite.beta.test", "gsuite.beta.test"},
	}
	for _, c := range cases {
		cert, err := r.GetCertificate(hello(c.sni))
		if err != nil {
			t.Fatalf("%s: %v", c.sni, err)
		}
		if got := namesOf(t, cert); len(got) == 0 || got[0] != c.want {
			t.Fatalf("%s served %v, want leaf for %s", c.sni, got, c.want)
		}
	}
}

// No SNI and an unknown name both fall back to the first pair, so the
// handshake completes and the client reports a normal mismatch.
func TestSNIFallsBackToFirstPair(t *testing.T) {
	dir := t.TempDir()
	a := mintPair(t, dir, "o365", "alpha.test", "*.alpha.test")
	b := mintPair(t, dir, "gsuite", "gsuite.beta.test", "*.gsuite.beta.test")

	r, err := NewReloaderPairs([]Pair{a, b})
	if err != nil {
		t.Fatalf("reloader: %v", err)
	}
	for _, sni := range []string{"", "unknown.example.com"} {
		cert, err := r.GetCertificate(hello(sni))
		if err != nil {
			t.Fatalf("sni %q: %v", sni, err)
		}
		if got := namesOf(t, cert); got[0] != "alpha.test" {
			t.Fatalf("sni %q served %v, want the first pair", sni, got)
		}
	}
}

// A wildcard covers one label, no more. Anything deeper must not match, or a
// certificate could appear to cover names it does not.
func TestWildcardCoversOneLabelOnly(t *testing.T) {
	cases := []struct {
		pattern, host string
		want          bool
	}{
		{"*.test.local", "login.test.local", true},
		{"*.test.local", "test.local", false},
		{"*.test.local", "a.b.test.local", false},
		{"*.test.local", "xlogin.test.local", true},
		{"test.local", "test.local", true},
		{"test.local", "login.test.local", false},
		{"*.test.local", "login.test.local.evil.com", false},
		{"*.test.local", "evil.test.local.attacker.com", false},
	}
	for _, c := range cases {
		if got := nameMatches(c.pattern, c.host); got != c.want {
			t.Fatalf("nameMatches(%q, %q) = %v, want %v", c.pattern, c.host, got, c.want)
		}
	}
}

// A renewed certificate replaces the old one on the next handshake, with no
// restart and no gap.
func TestReloadPicksUpRenewedPair(t *testing.T) {
	dir := t.TempDir()
	pair := mintPair(t, dir, "o365", "test.local", "*.test.local")

	r, err := NewReloaderPairs([]Pair{pair})
	if err != nil {
		t.Fatalf("reloader: %v", err)
	}
	first, err := r.GetCertificate(hello("login.test.local"))
	if err != nil {
		t.Fatalf("first: %v", err)
	}
	if got := namesOf(t, first)[0]; got != "test.local" {
		t.Fatalf("first cert = %v", got)
	}

	// Rewrite in place with a wider SAN set, the way certbot does.
	renewed := mintPair(t, dir, "renewed", "test.local", "*.test.local", "*.newdomain.test")
	data, err := os.ReadFile(renewed.CertFile)
	if err != nil {
		t.Fatalf("read renewed: %v", err)
	}
	if err := os.WriteFile(pair.CertFile, data, 0o600); err != nil {
		t.Fatalf("overwrite cert: %v", err)
	}
	keyData, err := os.ReadFile(renewed.KeyFile)
	if err != nil {
		t.Fatalf("read renewed key: %v", err)
	}
	if err := os.WriteFile(pair.KeyFile, keyData, 0o600); err != nil {
		t.Fatalf("overwrite key: %v", err)
	}
	// Filesystem timestamp granularity can put the rewrite inside the same
	// tick, which would look unchanged to the watcher.
	now := time.Now().Add(2 * time.Second)
	os.Chtimes(pair.CertFile, now, now)

	second, err := r.GetCertificate(hello("login.test.local"))
	if err != nil {
		t.Fatalf("second: %v", err)
	}
	if len(namesOf(t, second)) != 3 {
		t.Fatalf("renewed cert names = %v, want the expanded SAN set", namesOf(t, second))
	}
}

// A broken renewal must not take the listener down: the previous pair keeps
// serving until a valid one appears.
func TestBrokenRenewalKeepsServingPreviousPair(t *testing.T) {
	dir := t.TempDir()
	pair := mintPair(t, dir, "o365", "test.local", "*.test.local")

	r, err := NewReloaderPairs([]Pair{pair})
	if err != nil {
		t.Fatalf("reloader: %v", err)
	}
	if _, err := r.GetCertificate(hello("login.test.local")); err != nil {
		t.Fatalf("first: %v", err)
	}

	if err := os.WriteFile(pair.CertFile, []byte("not a certificate"), 0o600); err != nil {
		t.Fatalf("corrupt cert: %v", err)
	}
	now := time.Now().Add(2 * time.Second)
	os.Chtimes(pair.CertFile, now, now)

	cert, err := r.GetCertificate(hello("login.test.local"))
	if err != nil {
		t.Fatalf("a broken renewal must not fail the handshake: %v", err)
	}
	if got := namesOf(t, cert)[0]; got != "test.local" {
		t.Fatalf("kept serving %v, want the previous pair", got)
	}
}

// An empty pair list is a startup error, not a server that handshakes nothing.
func TestNewReloaderPairsRejectsEmpty(t *testing.T) {
	if _, err := NewReloaderPairs(nil); err == nil {
		t.Fatal("expected an error for an empty pair list")
	}
}
