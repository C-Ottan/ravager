// ── proxy/lures.go ───────────────────────────────────────────
package proxy

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Lure is a single entry path that grants access to the proxy. Anything that
// does not carry a live lure path (or a clearance cookie issued from one) gets
// the spoof page instead of the phishlet.
type Lure struct {
	ID        string    `json:"id"`
	Phishlet  string    `json:"phishlet"`
	Sub       string    `json:"sub"`
	Path      string    `json:"path"`
	Note      string    `json:"note"`
	// Gate is the external verification page for this lure, if any. When set,
	// the public link is <gate>?l=<id> and the gate redirects to the phish host.
	Gate      string    `json:"gate,omitempty"`
	Created   time.Time `json:"created"`
	Hits      int       `json:"hits"`
	LastHit   time.Time `json:"last_hit"`
	PausedTil time.Time `json:"paused_till"`

	re *regexp.Regexp
}

// Active reports whether the lure currently grants access.
func (l *Lure) Active(now time.Time) bool {
	return l.PausedTil.IsZero() || now.After(l.PausedTil)
}

// LureStore holds lures in memory and mirrors them to disk.
type LureStore struct {
	mu    sync.RWMutex
	items map[string]*Lure
	path  string
}

func NewLureStore(dir string) *LureStore {
	ls := &LureStore{items: make(map[string]*Lure)}
	if dir == "" {
		return ls
	}
	ls.path = filepath.Join(dir, "lures.json")
	ls.load()
	return ls
}

func (ls *LureStore) load() {
	data, err := os.ReadFile(ls.path)
	if err != nil {
		return
	}
	var list []*Lure
	if json.Unmarshal(data, &list) != nil {
		return
	}
	for _, l := range list {
		if l == nil || l.Path == "" {
			continue
		}
		if err := l.compile(); err != nil {
			continue
		}
		ls.items[l.ID] = l
	}
}

// save rewrites the lure file. Callers hold the write lock.
func (ls *LureStore) save() {
	if ls.path == "" {
		return
	}
	list := make([]*Lure, 0, len(ls.items))
	for _, l := range ls.items {
		list = append(list, l)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Created.After(list[j].Created) })
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return
	}
	os.WriteFile(ls.path, data, 0o600)
}

func (l *Lure) compile() error {
	re, err := regexp.Compile("^" + globToRegex(l.Path) + "$")
	if err != nil {
		return err
	}
	l.re = re
	return nil
}

func randomPath() string {
	b := make([]byte, 5)
	rand.Read(b)
	return "/" + hex.EncodeToString(b)
}

// Add creates a lure. An empty path gets a random one.
func (ls *LureStore) Add(phishlet, path, note string) (*Lure, error) {
	return ls.AddWithSub(phishlet, "", path, note)
}

// AddWithSub creates a lure that is reached through sub.phish-domain rather
// than the campaign's landing host. A lure entry is a host plus a path, and the
// host is what the visitor actually types into a browser.
func normalizeLureSub(sub string) (string, error) {
	sub = strings.ToLower(strings.TrimSpace(sub))
	sub = strings.TrimSuffix(sub, ".")
	if sub != "" && !subdomainRe.MatchString(sub) {
		return "", fmt.Errorf("invalid subdomain %q", sub)
	}
	return sub, nil
}

func (ls *LureStore) AddWithSub(phishlet, sub, path, note string) (*Lure, error) {
	var err error
	sub, err = normalizeLureSub(sub)
	if err != nil {
		return nil, err
	}
	path = strings.TrimSpace(path)
	if path == "" {
		path = randomPath()
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	l := &Lure{
		ID:       hex.EncodeToString(mustRand(6)),
		Phishlet: phishlet,
		Sub:      sub,
		Path:     path,
		Note:     note,
		Created:  time.Now(),
	}
	if err := l.compile(); err != nil {
		return nil, fmt.Errorf("invalid path %q: %w", path, err)
	}
	ls.mu.Lock()
	defer ls.mu.Unlock()
	ls.items[l.ID] = l
	ls.save()
	return l, nil
}

// AddBatch creates n lures for one phishlet in one save. Every lure gets its
// own random path, so a batch of recipients never shares a single link: if one
// link is reported and paused, the rest of the batch stays live.
func (ls *LureStore) AddBatch(phishlet, sub, note string, n int) ([]*Lure, error) {
	if n < 1 {
		return nil, fmt.Errorf("count must be at least 1")
	}
	if n > 1000 {
		return nil, fmt.Errorf("count must be 1000 or fewer")
	}
	var err error
	sub, err = normalizeLureSub(sub)
	if err != nil {
		return nil, err
	}
	ls.mu.Lock()
	defer ls.mu.Unlock()
	takenPath := make(map[string]bool, len(ls.items)+n)
	takenID := make(map[string]bool, len(ls.items)+n)
	for id, l := range ls.items {
		takenID[id] = true
		takenPath[l.Path] = true
	}
	now := time.Now()
	made := make([]*Lure, 0, n)
	for i := 0; i < n; i++ {
		path := ""
		for tries := 0; tries < 32; tries++ {
			p := randomPath()
			if !takenPath[p] {
				path = p
				break
			}
		}
		if path == "" {
			return nil, fmt.Errorf("could not allocate a unique lure path")
		}
		id := ""
		for tries := 0; tries < 32; tries++ {
			cand := hex.EncodeToString(mustRand(6))
			if !takenID[cand] {
				id = cand
				break
			}
		}
		if id == "" {
			return nil, fmt.Errorf("could not allocate a unique lure id")
		}
		l := &Lure{
			ID:       id,
			Phishlet: phishlet,
			Sub:      sub,
			Path:     path,
			Note:     note,
			Created:  now,
		}
		if err := l.compile(); err != nil {
			return nil, fmt.Errorf("invalid path %q: %w", path, err)
		}
		takenPath[path] = true
		takenID[id] = true
		ls.items[id] = l
		made = append(made, l)
	}
	ls.save()
	return made, nil
}

var subdomainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

func mustRand(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func (ls *LureStore) Delete(id string) bool {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	if _, ok := ls.items[id]; !ok {
		return false
	}
	delete(ls.items, id)
	ls.save()
	return true
}

// Get returns the lure with id, or nil.
func (ls *LureStore) Get(id string) *Lure {
	ls.mu.RLock()
	defer ls.mu.RUnlock()
	l, ok := ls.items[id]
	if !ok {
		return nil
	}
	cp := *l
	return &cp
}

// SetGate attaches a verification-gate URL to one lure. An empty gate clears
// it and the lure falls back to its direct phish-host link.
func (ls *LureStore) SetGate(id, gate string) bool {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	l, ok := ls.items[id]
	if !ok {
		return false
	}
	l.Gate = strings.TrimSpace(gate)
	ls.save()
	return true
}

// SetGateFor attaches the same gate to several lures in one save, which is
// what a batch generation needs.
func (ls *LureStore) SetGateFor(ids []string, gate string) int {
	gate = strings.TrimSpace(gate)
	ls.mu.Lock()
	defer ls.mu.Unlock()
	n := 0
	for _, id := range ids {
		if l, ok := ls.items[id]; ok {
			l.Gate = gate
			n++
		}
	}
	if n > 0 {
		ls.save()
	}
	return n
}

// DeleteFor removes every lure that belongs to phishlet, so a retired domain
// does not leave old gating paths behind for the next campaign that reuses
// the same phishlet name.
func (ls *LureStore) DeleteFor(phishlet string) int {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	n := 0
	for id, l := range ls.items {
		if l.Phishlet == phishlet {
			delete(ls.items, id)
			n++
		}
	}
	if n > 0 {
		ls.save()
	}
	return n
}

// Pause suspends a lure for d. A zero duration clears the pause.
func (ls *LureStore) Pause(id string, d time.Duration) bool {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	l, ok := ls.items[id]
	if !ok {
		return false
	}
	if d <= 0 {
		l.PausedTil = time.Time{}
	} else {
		l.PausedTil = time.Now().Add(d)
	}
	ls.save()
	return true
}

func (ls *LureStore) List() []*Lure {
	ls.mu.RLock()
	defer ls.mu.RUnlock()
	out := make([]*Lure, 0, len(ls.items))
	for _, l := range ls.items {
		cp := *l
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// hostFor is the public host a lure's link is built on: sub.phish-domain when
// the lure names a subdomain, otherwise the campaign's landing host.
func (l *Lure) hostFor(domain, landingSub string) string {
	sub := l.Sub
	if sub == "" {
		sub = landingSub
	}
	if sub == "" {
		return domain
	}
	return sub + "." + domain
}

// Match returns the lure for phishlet whose public host is host and whose path
// equals p, or nil. The host is part of the match because a lure is an entry
// point on one host: a lure /login on login.phish-domain must not swallow the
// upstream's own redirect to www.phish-domain/login, which is a real page on
// another host. A lure created for one campaign never opens the gate for
// another: with several phishlets live, an O365 lure path must not clear a
// GSuite engine. Lures saved before the phishlet field existed carry an empty
// name and still match any campaign. Matching lures record a hit. Paused lures
// still match so the operator can see traffic while paused.
func (ls *LureStore) Match(phishlet, host, p, domain, landingSub string) *Lure {
	host = strings.ToLower(strings.TrimSpace(host))
	ls.mu.RLock()
	var hit *Lure
	for _, l := range ls.items {
		if l.Phishlet != "" && l.Phishlet != phishlet {
			continue
		}
		if l.hostFor(domain, landingSub) != host {
			continue
		}
		if l.re != nil && l.re.MatchString(p) {
			hit = l
			break
		}
	}
	ls.mu.RUnlock()
	if hit == nil {
		return nil
	}
	return hit
}

// Hit records one arrival through a lure: it bumps the hit counter and stamps
// the last-hit time. Match is a pure lookup because it runs on every request
// (the human gate check and the authorization check both call it), and counting
// there either double-counted a plain lure or missed a gated one entirely.
func (ls *LureStore) Hit(id string) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	l, ok := ls.items[id]
	if !ok {
		return
	}
	l.Hits++
	l.LastHit = time.Now()
	ls.save()
}

// LenFor reports how many lures belong to phishlet, which is what decides
// whether that campaign is gated at all. A campaign with no lures accepts
// everything; a campaign with one lure accepts only that path.
func (ls *LureStore) LenFor(phishlet string) int {
	ls.mu.RLock()
	defer ls.mu.RUnlock()
	n := 0
	for _, l := range ls.items {
		if l.Phishlet == "" || l.Phishlet == phishlet {
			n++
		}
	}
	return n
}

// HasPath reports whether p is a live lure path for phishlet on host, without
// recording a hit. Used to tell a blocked fingerprint that knew the lure path
// (a real visitor) from one that was guessing.
func (ls *LureStore) HasPath(phishlet, host, p, domain, landingSub string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	ls.mu.RLock()
	defer ls.mu.RUnlock()
	for _, l := range ls.items {
		if l.Phishlet != "" && l.Phishlet != phishlet {
			continue
		}
		if l.hostFor(domain, landingSub) != host {
			continue
		}
		if l.re != nil && l.re.MatchString(p) && l.Active(time.Now()) {
			return true
		}
	}
	return false
}

// ListFor returns the lures belonging to phishlet.
func (ls *LureStore) ListFor(phishlet string) []*Lure {
	all := ls.List()
	out := make([]*Lure, 0, len(all))
	for _, l := range all {
		if l.Phishlet == "" || l.Phishlet == phishlet {
			out = append(out, l)
		}
	}
	return out
}

func (ls *LureStore) Len() int {
	ls.mu.RLock()
	defer ls.mu.RUnlock()
	return len(ls.items)
}
