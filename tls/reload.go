// ── tls/reload.go ─────────────────────────────────────────────
// Let's Encrypt certificates last 90 days and certbot rewrites them in place
// on renewal. A server that reads the files once at startup keeps serving the
// expired pair until someone restarts it, so every file is re-read whenever it
// changes on disk.
//
// Multiple pairs are served at once and selected by SNI, because two campaigns
// on two domains need two certificates and one listener.
package tls

import (
	"crypto/tls"
	"crypto/x509"
	"log"
	"os"
	"strings"
	"sync"
	"time"
)

// Pair is one certificate and its key on disk.
type Pair struct {
	CertFile string
	KeyFile  string
}

// entry is a loaded pair plus the names it is valid for, taken from the leaf
// certificate so the match always agrees with what a client will validate.
type entry struct {
	pair    Pair
	cert    *tls.Certificate
	names   []string
	modTime time.Time
	size    int64
}

// Reloader serves one or more certificate pairs and picks up replacements
// without a restart.
type Reloader struct {
	mu      sync.RWMutex
	entries []*entry
}

// NewReloader loads a single pair. It is the shape callers used before SNI
// selection existed, and it still builds exactly one entry.
func NewReloader(certFile, keyFile string) (*Reloader, error) {
	return NewReloaderPairs([]Pair{{CertFile: certFile, KeyFile: keyFile}})
}

// NewReloaderPairs loads every pair once so bad paths fail at startup rather
// than on the first request.
func NewReloaderPairs(pairs []Pair) (*Reloader, error) {
	if len(pairs) == 0 {
		return nil, os.ErrNotExist
	}
	r := &Reloader{}
	for _, p := range pairs {
		e, err := loadPair(p)
		if err != nil {
			return nil, err
		}
		r.entries = append(r.entries, e)
	}
	return r, nil
}

func loadPair(p Pair) (*entry, error) {
	info, err := os.Stat(p.CertFile)
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(p.CertFile, p.KeyFile)
	if err != nil {
		return nil, err
	}
	if cert.Leaf == nil && len(cert.Certificate) > 0 {
		cert.Leaf, _ = x509.ParseCertificate(cert.Certificate[0])
	}
	return &entry{
		pair:    p,
		cert:    &cert,
		names:   certNames(&cert),
		modTime: info.ModTime(),
		size:    info.Size(),
	}, nil
}

// certNames collects every name the leaf claims: DNS SANs plus the common
// name, lowercased and de-duplicated.
func certNames(cert *tls.Certificate) []string {
	if cert.Leaf == nil {
		return nil
	}
	seen := make(map[string]bool)
	out := make([]string, 0, len(cert.Leaf.DNSNames)+1)
	add := func(n string) {
		n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
		if n == "" || seen[n] {
			return
		}
		seen[n] = true
		out = append(out, n)
	}
	for _, n := range cert.Leaf.DNSNames {
		add(n)
	}
	add(cert.Leaf.Subject.CommonName)
	return out
}

// nameMatches reports whether a certificate name covers host. A wildcard
// covers exactly one label, so *.example.com matches a.example.com but not
// a.b.example.com.
func nameMatches(pattern, host string) bool {
	if pattern == host {
		return true
	}
	if !strings.HasPrefix(pattern, "*.") {
		return false
	}
	suffix := pattern[1:] // ".example.com"
	if !strings.HasSuffix(host, suffix) {
		return false
	}
	label := strings.TrimSuffix(host, suffix)
	return label != "" && !strings.Contains(label, ".")
}

// match returns the entry whose certificate covers name, or the first entry
// when nothing matches. Falling back beats failing: a client that arrives with
// an unexpected name still gets a handshake, and the mismatch surfaces the way
// a client already knows how to report it instead of as a connection reset.
func (r *Reloader) match(name string) *entry {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if name != "" {
		for _, e := range r.entries {
			for _, n := range e.names {
				if nameMatches(n, name) {
					return e
				}
			}
		}
	}
	return r.entries[0]
}

// GetCertificate is the tls.Config hook.
func (r *Reloader) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.reloadIfChanged()
	if hello != nil && hello.Conn != nil {
		recordFingerprint(hello.Conn.RemoteAddr().String(), hello)
	}

	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.entries) == 0 {
		return nil, os.ErrNotExist
	}
	return r.match(hello.ServerName).cert, nil
}

// reloadIfChanged re-reads any pair whose files moved, keeping the previous
// copy on a failed load so a renewal in progress never serves nothing.
func (r *Reloader) reloadIfChanged() {
	r.mu.RLock()
	stale := make([]Pair, 0, len(r.entries))
	for _, e := range r.entries {
		info, err := os.Stat(e.pair.CertFile)
		if err != nil {
			continue
		}
		if !info.ModTime().Equal(e.modTime) || info.Size() != e.size {
			stale = append(stale, e.pair)
		}
	}
	r.mu.RUnlock()

	if len(stale) == 0 {
		return
	}
	for _, p := range stale {
		e, err := loadPair(p)
		if err != nil {
			log.Printf("TLS: keeping previous certificate for %s: %v", p.CertFile, err)
			continue
		}
		r.mu.Lock()
		for i, old := range r.entries {
			if old.pair == p {
				r.entries[i] = e
				break
			}
		}
		r.mu.Unlock()
		log.Printf("TLS: reloaded certificate from %s (%s)", p.CertFile, strings.Join(e.names, ", "))
	}
}

// Config builds a tls.Config backed by the reloader.
func (r *Reloader) Config() *tls.Config {
	return &tls.Config{
		GetCertificate: r.GetCertificate,
		MinVersion:     tls.VersionTLS12,
	}
}

// Names lists every name the loaded pairs cover, for startup logging.
func (r *Reloader) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []string
	for _, e := range r.entries {
		out = append(out, e.names...)
	}
	return out
}

// CertSummary is one served certificate described the way an operator reads it:
// the names a client may ask for, who signed it, and when it stops being valid.
type CertSummary struct {
	Names   []string
	Issuer  string
	Expires string
}

func (e *entry) summary() CertSummary {
	s := CertSummary{Names: append([]string(nil), e.names...)}
	if e.cert == nil || e.cert.Leaf == nil {
		return s
	}
	leaf := e.cert.Leaf
	s.Issuer = IssuerLabel(leaf.Issuer.Organization, leaf.Issuer.CommonName)
	s.Expires = leaf.NotAfter.Format("2006-01-02")
	return s
}

// IssuerLabel names a certificate's issuer the way an operator reads it.
// Let's Encrypt's intermediates carry an opaque CommonName (YE2, R10, E5) with
// the brand in Organization, so the brand leads and the CN is kept as a suffix:
// "Let's Encrypt YE2". A CA whose CN already is the brand is not repeated.
func IssuerLabel(org []string, cn string) string {
	o, c := "", strings.TrimSpace(cn)
	if len(org) > 0 {
		o = strings.TrimSpace(org[0])
	}
	switch {
	case o != "" && c != "" && !strings.EqualFold(o, c):
		return o + " " + c
	case o != "":
		return o
	default:
		return c
	}
}

// Summaries lists every certificate this process serves.
func (r *Reloader) Summaries() []CertSummary {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]CertSummary, 0, len(r.entries))
	for _, e := range r.entries {
		out = append(out, e.summary())
	}
	return out
}

// Covers reports the certificate a client asking for host will actually be
// handed, using the same match the handshake uses. The dashboard needs this to
// answer "is TLS set up here" without a network round trip: on a lab box the
// phish domains resolve to loopback, where an unrelated service may own :443,
// so a dial can fail while the certificate is perfectly fine.
func (r *Reloader) Covers(host string) (CertSummary, bool) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return CertSummary{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.entries) == 0 {
		return CertSummary{}, false
	}
	e := r.match(host)
	for _, n := range e.names {
		if nameMatches(n, host) {
			return e.summary(), true
		}
	}
	return CertSummary{}, false
}
