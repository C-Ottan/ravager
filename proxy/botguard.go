// ── proxy/botguard.go ────────────────────────────────────────
package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	evintls "ravager/tls"
)

const (
	cookieBG = "ravager_bg"
	bgPath   = "/__bg"
	bgTTL    = 24 * time.Hour
)

// botUAPatterns matches the user agents that announce automation. A real
// browser never contains these tokens; a scanner, a curl loop or a headless
// driver almost always does.
var botUAPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)curl/`),
	regexp.MustCompile(`(?i)wget/`),
	regexp.MustCompile(`(?i)python-requests`),
	regexp.MustCompile(`(?i)python-urllib`),
	regexp.MustCompile(`(?i)go-http-client`),
	regexp.MustCompile(`(?i)java/`),
	regexp.MustCompile(`(?i)okhttp`),
	regexp.MustCompile(`(?i)httpclient`),
	regexp.MustCompile(`(?i)headless`),
	regexp.MustCompile(`(?i)phantomjs`),
	regexp.MustCompile(`(?i)selenium`),
	regexp.MustCompile(`(?i)playwright`),
	regexp.MustCompile(`(?i)puppeteer`),
	regexp.MustCompile(`(?i)webdriver`),
	regexp.MustCompile(`(?i)bot\b`),
	regexp.MustCompile(`(?i)spider`),
	regexp.MustCompile(`(?i)crawl`),
	regexp.MustCompile(`(?i)scanner`),
	regexp.MustCompile(`(?i)slurp`),
	regexp.MustCompile(`(?i)facebookexternalhit`),
	regexp.MustCompile(`(?i)bingpreview`),
	regexp.MustCompile(`(?i)googlebot`),
	regexp.MustCompile(`(?i)ahrefs`),
	regexp.MustCompile(`(?i)semrush`),
}

// looksLikeBotUA reports whether the user agent announces automation.
func looksLikeBotUA(ua string) bool {
	ua = strings.TrimSpace(ua)
	if ua == "" {
		return true
	}
	for _, re := range botUAPatterns {
		if re.MatchString(ua) {
			return true
		}
	}
	return false
}

// bgTelemetry is the payload the injected challenge script posts back.
type bgTelemetry struct {
	Webdriver bool   `json:"w"`
	Plugins   int    `json:"p"`
	Langs     int    `json:"l"`
	Chrome    bool   `json:"c"`
	Touch     int    `json:"t"`
	Screen    string `json:"s"`
	Timezone  string `json:"tz"`
}

// telemetryIsBot scores the browser telemetry. A headless driver sets
// navigator.webdriver; a stripped browser reports no plugins and no languages.
// Anything else is treated as a real visitor.
func telemetryIsBot(t bgTelemetry) bool {
	if t.Webdriver {
		return true
	}
	if t.Plugins == 0 && t.Langs == 0 {
		return true
	}
	return false
}

// botguardScript is injected into every proxied HTML page. It collects a few
// browser signals and posts them to the challenge endpoint, which sets a
// clearance cookie. The script is obfuscated by ObfuscateHTML like any other
// injected code.
func botguardScript() string {
	return `<script>(function(){try{var d={w:navigator.webdriver===true,p:navigator.plugins?navigator.plugins.length:0,l:navigator.languages?navigator.languages.length:0,c:!!window.chrome,t:navigator.maxTouchPoints||0,s:screen.width+'x'+screen.height,tz:(Intl.DateTimeFormat().resolvedOptions().timeZone||'')};fetch('` + bgPath + `',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(d)}).catch(function(){});}catch(e){}})();</script>`
}

// ── fingerprint store ────────────────────────────────────────

// botRecord is one observed TLS fingerprint with its verdict history. A
// fingerprint is a stable identity for a client stack: a real browser keeps
// one across requests, a scanner keeps its own. Auto-blocking is keyed on it
// so a bot UA seen once is blocked on every later connection even if the UA
// changes.
type botRecord struct {
	Hash      string    `json:"hash"`
	Hits      int64     `json:"hits"`
	Blocked   bool      `json:"blocked"`
	Auto      bool      `json:"auto"`
	Human     bool      `json:"human"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	LastUA    string    `json:"last_ua"`
	LastIP    string    `json:"last_ip"`
	Reason    string    `json:"reason"`
}

// botStore holds the observed fingerprints and mirrors them to disk so the
// blocklist survives a restart.
type botStore struct {
	mu      sync.RWMutex
	records map[string]*botRecord
	path    string
}

var botguard = &botStore{records: map[string]*botRecord{}}

// BotguardOpen points the store at a state directory and loads the saved
// blocklist. Called once at startup next to Stats.Open.
func BotguardOpen(dir string) {
	if dir == "" {
		return
	}
	botguard.mu.Lock()
	defer botguard.mu.Unlock()
	botguard.path = filepath.Join(dir, "botguard.json")
	data, err := os.ReadFile(botguard.path)
	if err != nil {
		return
	}
	var list []*botRecord
	if json.Unmarshal(data, &list) != nil {
		return
	}
	for _, r := range list {
		if r != nil && r.Hash != "" {
			botguard.records[r.Hash] = r
		}
	}
}

func (s *botStore) saveLocked() {
	if s.path == "" {
		return
	}
	list := make([]*botRecord, 0, len(s.records))
	for _, r := range s.records {
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].LastSeen.After(list[j].LastSeen) })
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return
	}
	writeFileAtomic(s.path, data, 0o600)
}

// observe records a sighting of a fingerprint. reason names why it was
// flagged; autoBlock marks the fingerprint blocked unless it has already
// proven human through telemetry.
func (s *botStore) observe(fp, ip, ua, reason string, autoBlock bool) {
	if fp == "" {
		return
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.records[fp]
	if !ok {
		r = &botRecord{Hash: fp, FirstSeen: now}
		s.records[fp] = r
	}
	r.Hits++
	r.LastSeen = now
	if ip != "" {
		r.LastIP = ip
	}
	if ua != "" {
		r.LastUA = ua
	}
	if reason != "" {
		r.Reason = reason
	}
	if autoBlock && !r.Human && !r.Blocked {
		r.Blocked = true
		r.Auto = true
	}
	s.saveLocked()
}

// markHuman records that this fingerprint passed the telemetry challenge, so
// it is never auto-blocked later.
func (s *botStore) markHuman(fp string) {
	if fp == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.records[fp]
	if !ok {
		r = &botRecord{Hash: fp, FirstSeen: time.Now()}
		s.records[fp] = r
	}
	r.Human = true
	r.Hits++
	r.LastSeen = time.Now()
	s.saveLocked()
}

func (s *botStore) isBlocked(fp string) bool {
	if fp == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.records[fp]
	return ok && r.Blocked
}

// SetBlocked flips the block flag for one fingerprint. Clearing a block also
// clears the auto flag so the operator's choice sticks.
func (s *botStore) SetBlocked(fp string, blocked bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.records[fp]
	if !ok {
		return false
	}
	r.Blocked = blocked
	r.Auto = false
	if !blocked {
		r.Reason = ""
	}
	s.saveLocked()
	return true
}

// ClearAuto removes every auto-blocked fingerprint, leaving manual blocks in
// place.
func (s *botStore) ClearAuto() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range s.records {
		if r.Auto {
			r.Blocked = false
			r.Auto = false
			r.Reason = ""
			n++
		}
	}
	s.saveLocked()
	return n
}

// List returns every observed fingerprint, newest first.
func (s *botStore) List() []*botRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*botRecord, 0, len(s.records))
	for _, r := range s.records {
		cp := *r
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

// BotguardList is the dashboard read: every fingerprint plus the counts.
func BotguardList() ([]*botRecord, map[string]int) {
	list := botguard.List()
	blocked, auto, human := 0, 0, 0
	for _, r := range list {
		if r.Blocked {
			blocked++
		}
		if r.Auto {
			auto++
		}
		if r.Human {
			human++
		}
	}
	return list, map[string]int{"total": len(list), "blocked": blocked, "auto": auto, "human": human}
}

// BotguardSetBlocked is the dashboard write.
func BotguardSetBlocked(fp string, blocked bool) bool { return botguard.SetBlocked(fp, blocked) }

// BotguardClearAuto removes every auto-block.
func BotguardClearAuto() int { return botguard.ClearAuto() }

// clientIP strips the port from RemoteAddr.
func clientIP(r *http.Request) string { return stripPort(r.RemoteAddr) }

// botBlocked reports whether the request should be served the decoy because
// it looks automated. It records every sighting against the TLS fingerprint so
// the dashboard can show what is hitting the proxy and auto-block repeat
// offenders.
func (e *Engine) botBlocked(r *http.Request) bool {
	fp := evintls.FingerprintFor(r.RemoteAddr)
	ip := clientIP(r)
	ua := r.UserAgent()
	if looksLikeBotUA(ua) {
		botguard.observe(fp, ip, ua, "user-agent", true)
		return true
	}
	if botguard.isBlocked(fp) {
		botguard.observe(fp, ip, ua, "", false)
		return true
	}
	if c, err := r.Cookie(cookieBG); err == nil && c.Value == "0" {
		botguard.observe(fp, ip, ua, "telemetry", true)
		return true
	}
	botguard.observe(fp, ip, ua, "", false)
	return false
}

// handleBotGuard serves the telemetry challenge endpoint. It returns true when
// the request was handled, so ServeHTTP stops before the lure gate.
func (e *Engine) handleBotGuard(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != bgPath {
		return false
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return true
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return true
	}
	var t bgTelemetry
	if json.Unmarshal(body, &t) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return true
	}
	fp := evintls.FingerprintFor(r.RemoteAddr)
	val := "1"
	if telemetryIsBot(t) {
		val = "0"
		botguard.observe(fp, clientIP(r), r.UserAgent(), "telemetry", true)
	} else {
		botguard.markHuman(fp)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cookieBG,
		Value:    val,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(bgTTL),
	})
	w.WriteHeader(http.StatusNoContent)
	return true
}

