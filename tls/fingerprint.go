// ── tls/fingerprint.go ─────────────────────────────────────────────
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

// fpEntry is one observed ClientHello fingerprint keyed by the exact client
// socket (ip:port) that opened the TLS connection.
type fpEntry struct {
	hash string
	seen time.Time
}

var (
	fpMu   sync.RWMutex
	fpByIP = map[string]fpEntry{}
	fpTTL  = 10 * time.Minute
)

// fpKey normalises a remote address to the key the map is stored under. The
// port is kept: two clients behind one NAT (or a browser and the dashboard's
// own health probe on a lab box) share an IP but never a source port, so
// keying by IP alone let one client's ClientHello overwrite the other's
// fingerprint. http.Request.RemoteAddr carries the same ip:port the TLS
// handshake saw, so lookup and record still line up per connection.
func fpKey(remoteAddr string) string {
	addr := strings.TrimSpace(remoteAddr)
	if addr == "" {
		return ""
	}
	if host, port, err := net.SplitHostPort(addr); err == nil {
		return net.JoinHostPort(host, port)
	}
	return strings.Trim(addr, "[]")
}

// FingerprintFor returns the JA4-style fingerprint observed for the client at
// remoteAddr, or "" when none has been recorded yet.
func FingerprintFor(remoteAddr string) string {
	key := fpKey(remoteAddr)
	if key == "" {
		return ""
	}
	fpMu.RLock()
	e, ok := fpByIP[key]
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
	key := fpKey(remoteAddr)
	if key == "" {
		return
	}
	h := ja4Hash(hello)
	if h == "" {
		return
	}
	now := time.Now()
	fpMu.Lock()
	fpByIP[key] = fpEntry{hash: h, seen: now}
	// Drop entries that have aged out so the map cannot grow without bound
	// on a busy box. Cheap because the table is small and this runs per
	// handshake only when it is already taking the write lock.
	if len(fpByIP) > 256 {
		for k, e := range fpByIP {
			if now.Sub(e.seen) > fpTTL {
				delete(fpByIP, k)
			}
		}
	}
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
