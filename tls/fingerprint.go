// ── tls/fingerprint.go ───────────────────────────────────────
package tls

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"crypto/tls"
)

// fpEntry is one observed ClientHello fingerprint keyed by remote address.
type fpEntry struct {
	hash string
	seen time.Time
}

var (
	fpMu    sync.RWMutex
	fpByIP  = map[string]fpEntry{}
	fpTTL   = 10 * time.Minute
)

// FingerprintFor returns the JA4-style fingerprint observed for the client at
// remoteAddr, or "" when none has been recorded yet. The address is the
// host:port form from http.Request.RemoteAddr; the port is stripped because a
// browser opens a new connection per request and the port changes every time.
func FingerprintFor(remoteAddr string) string {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	fpMu.RLock()
	e, ok := fpByIP[host]
	fpMu.RUnlock()
	if !ok || time.Since(e.seen) > fpTTL {
		return ""
	}
	return e.hash
}

// recordFingerprint stores the fingerprint for the client's address.
func recordFingerprint(remoteAddr string, hello *tls.ClientHelloInfo) {
	if hello == nil || hello.Conn == nil {
		return
	}
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	h := ja4Hash(hello)
	if h == "" {
		return
	}
	fpMu.Lock()
	fpByIP[host] = fpEntry{hash: h, seen: time.Now()}
	fpMu.Unlock()
}

// ja4Hash builds a compact JA4-like fingerprint from the ClientHello: TLS
// version, cipher suites, extensions and ALPN, hashed so the raw values are
// not stored. It is not a byte-exact JA4 implementation; it is a stable
// identifier that separates a real browser from a scripted client.
func ja4Hash(hello *tls.ClientHelloInfo) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%04x", hello.SupportedVersions)
	if len(hello.SupportedVersions) > 0 {
		fmt.Fprintf(&b, "%04x", hello.SupportedVersions[0])
	}
	suites := append([]uint16(nil), hello.CipherSuites...)
	sort.Slice(suites, func(i, j int) bool { return suites[i] < suites[j] })
	for _, s := range suites {
		fmt.Fprintf(&b, "%04x", s)
	}
	b.WriteByte('|')
	for _, e := range hello.Extensions {
		fmt.Fprintf(&b, "%04x", uint16(e))
	}
	b.WriteByte('|')
	b.WriteString(strings.Join(hello.SupportedProtos, ","))
	b.WriteByte('|')
	b.WriteString(hello.ServerName)
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:8])
}

