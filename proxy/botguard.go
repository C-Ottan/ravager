// ── proxy/botguard.go ────────────────────────────────────────
package proxy

import (
	"encoding/json"
	"io"
	"net"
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
	cookieBG = "_bg"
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
	// Reputation / scanner agents that classify sites. Netcraft is the one
	// sending abuse reports; the rest are the common URL-scanner and
	// email-security crawlers.
	regexp.MustCompile(`(?i)netcraft`),
	regexp.MustCompile(`(?i)nssurvey`),
	regexp.MustCompile(`(?i)urlscan`),
	regexp.MustCompile(`(?i)virustotal`),
	regexp.MustCompile(`(?i)censys`),
	regexp.MustCompile(`(?i)shodan`),
	regexp.MustCompile(`(?i)proofpoint`),
	regexp.MustCompile(`(?i)mimecast`),
	regexp.MustCompile(`(?i)barracuda`),
	regexp.MustCompile(`(?i)zscaler`),
	regexp.MustCompile(`(?i)symantec`),
	regexp.MustCompile(`(?i)forcepoint`),
	regexp.MustCompile(`(?i)recordedfuture`),
	regexp.MustCompile(`(?i)expanse`),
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

// isLocalIP reports whether ip is loopback, private or link-local. A lab box
// serves every phish host from 192.168.x.x or 127.0.0.1, where the browser,
// the dashboard's own domain probe and any script all share one address, so
// behavioural auto-blocking would flag the operator's own browser. Production
// victims arrive from public addresses and are judged exactly as before.
func isLocalIP(ip string) bool {
	p := net.ParseIP(stripPort(strings.TrimSpace(ip)))
	if p == nil {
		return false
	}
	return p.IsLoopback() || p.IsPrivate() || p.IsLinkLocalUnicast()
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
	// BlockedAt is the moment the fingerprint became blocked. The bell stamps
	// on it so a re-sighting does not re-ring the same block.
	BlockedAt time.Time `json:"blocked_at,omitempty"`
	// AfterLure marks a blocked fingerprint that requested a live lure path.
	// A bot does not know the lure path, so this is the signal that a real
	// visitor may have been turned away.
	AfterLure bool   `json:"after_lure,omitempty"`
	LastUA    string `json:"last_ua"`
	LastIP    string `json:"last_ip"`
	Reason    string `json:"reason"`

	// Paths is the set of distinct request paths this fingerprint has asked
	// for, capped so a crawler cannot grow the record without bound. A real
	// visitor walks one lure and a handful of assets; a scanner walks every
	// path it can guess.
	Paths []string `json:"paths,omitempty"`

	// Telemetry is the last browser report posted to /__bg, kept so the
	// dashboard can show what a fingerprint claimed about itself.
	Webdriver bool   `json:"webdriver,omitempty"`
	Plugins   int    `json:"plugins,omitempty"`
	Langs     int    `json:"langs,omitempty"`
	Screen    string `json:"screen,omitempty"`
	Timezone  string `json:"timezone,omitempty"`
	ISP       string `json:"isp,omitempty"`
	Country   string `json:"country,omitempty"`
}

// Auto-block thresholds. A fingerprint that is not proven human is blocked
// once it looks like a crawler: too many hits, too many distinct paths, or a
// datacenter address. The limits are deliberately generous so a real visitor
// reloading a page a few times is never caught.
const (
	autoHitLimit  = 25
	autoPathLimit = 10
	autoPathsKept = 24
)

// datacenterISPs matches the hosting providers scanners usually run from. A
// residential victim never resolves to one of these.
var datacenterISPs = []string{
	"amazon", "aws", "digitalocean", "hetzner", "ovh", "linode", "akamai",
	"vultr", "google cloud", "microsoft azure", "azure", "oracle", "contabo",
	"scaleway", "cloudflare", "alibaba", "tencent", "choopa", "leaseweb",
	"m247", "datacamp", "packet", "equinix", "hostinger", "ionos", "netcup",
}

// hostingISPs are the pure hosting networks: nobody browses the web from
// them, so a fingerprint that resolves to one is blocked on its first hit
// instead of waiting for the three-hit rule. Cloudflare and Akamai are left
// out on purpose: corporate Zscaler/WARP egress resolves there and a real
// victim can come from those ranges.
var hostingISPs = []string{
	"amazon", "aws", "digitalocean", "hetzner", "ovh", "linode", "vultr",
	"google cloud", "microsoft azure", "azure", "oracle", "contabo",
	"scaleway", "alibaba", "tencent", "choopa", "leaseweb", "m247",
	"datacamp", "packet", "equinix", "hostinger", "ionos", "netcup",
	"solidcore", "bandito", "sapinet", "virtual systems", "eweka", "railway",
	"dedik", "1337 services", "techties", "ucloud", "timeweb", "hypernet",
	"cloudie", "tal.de", "mistral", "sakura", "hivelocity", "interserver",
	"aceville", "ps internet", "dedicatednodes", "nieuwenhuis",
}

// isHostingISP reports whether isp is a pure hosting network.
func isHostingISP(isp string) bool {
	isp = strings.ToLower(isp)
	if isp == "" {
		return false
	}
	for _, d := range hostingISPs {
		if strings.Contains(isp, d) {
			return true
		}
	}
	return false
}

func isDatacenterISP(isp string) bool {
	isp = strings.ToLower(isp)
	if isp == "" {
		return false
	}
	for _, d := range datacenterISPs {
		if strings.Contains(isp, d) {
			return true
		}
	}
	return false
}

// botStore holds the observed fingerprints and mirrors them to disk so the
// blocklist survives a restart.
type botStore struct {
	mu      sync.RWMutex
	records map[string]*botRecord
	path    string
	geoBusy map[string]bool
	ispPath string

	lastPrune time.Time

	// blockedISPs holds operator-chosen ISP patterns (lowercased). Any
	// fingerprint whose resolved ISP contains one of them is blocked, even
	// after it passed telemetry.
	blockedISPs map[string]bool
}

var botguard = &botStore{records: map[string]*botRecord{}, geoBusy: map[string]bool{}, blockedISPs: map[string]bool{}}

// geoLookup resolves the ISP for a fingerprint once, in the background, and
// feeds the result back into the auto-block rules.
func (s *botStore) geoLookup(fp, ip string) {
	if fp == "" || ip == "" {
		return
	}
	s.mu.Lock()
	if s.geoBusy[fp] {
		s.mu.Unlock()
		return
	}
	if r, ok := s.records[fp]; ok && r.ISP != "" {
		s.mu.Unlock()
		return
	}
	if s.geoBusy == nil {
		s.geoBusy = map[string]bool{}
	}
	s.geoBusy[fp] = true
	s.mu.Unlock()
	g := fetchGeo(ip)
	s.recordGeo(fp, g.ISP, g.Country)
	s.mu.Lock()
	delete(s.geoBusy, fp)
	s.mu.Unlock()
}

// BotguardOpen points the store at a state directory and loads the saved
// blocklist. Called once at startup next to Stats.Open.
func BotguardOpen(dir string) {
	if dir == "" {
		return
	}
	botguard.mu.Lock()
	defer botguard.mu.Unlock()
	botguard.path = filepath.Join(dir, "botguard.json")
	if data, err := os.ReadFile(botguard.path); err == nil {
		var list []*botRecord
		if json.Unmarshal(data, &list) == nil {
			for _, r := range list {
				if r != nil && r.Hash != "" {
					botguard.records[r.Hash] = r
				}
			}
		}
	}
	botguard.ispPath = filepath.Join(dir, "botguard-isps.json")
	if data, err := os.ReadFile(botguard.ispPath); err == nil {
		var list []string
		if json.Unmarshal(data, &list) == nil {
			if botguard.blockedISPs == nil {
				botguard.blockedISPs = map[string]bool{}
			}
			for _, isp := range list {
				if n := strings.ToLower(strings.TrimSpace(isp)); n != "" {
					botguard.blockedISPs[n] = true
				}
			}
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
		r.markBlocked(true, reason)
	}
	s.judgeLocked(r)
	s.pruneLocked(now)
	s.saveLocked()
}

// Retention windows for the live table. Observed fingerprints are one-off
// scanners and age out quickly; a verified human is kept longer because a
// returning victim may come back to finish a stalled sign-in.
const (
	pruneObserved = 7 * 24 * time.Hour
	pruneHuman    = 30 * 24 * time.Hour
	pruneEvery    = time.Hour
	archiveCap    = 400
)

// pruneLocked drops stale live records and trims the blocked archive so the
// store and the dashboard never grow without bound. Blocked fingerprints are
// kept (they are the blocklist) but the oldest beyond archiveCap go.
func (s *botStore) pruneLocked(now time.Time) {
	if !s.lastPrune.IsZero() && now.Sub(s.lastPrune) < pruneEvery {
		return
	}
	s.lastPrune = now
	var blocked []*botRecord
	for h, r := range s.records {
		if r == nil {
			delete(s.records, h)
			continue
		}
		if r.Blocked {
			blocked = append(blocked, r)
			continue
		}
		age := now.Sub(r.LastSeen)
		if r.Human {
			if age > pruneHuman {
				delete(s.records, h)
			}
		} else if age > pruneObserved {
			delete(s.records, h)
		}
	}
	if len(blocked) > archiveCap {
		sort.Slice(blocked, func(i, j int) bool {
			return blocked[i].LastSeen.After(blocked[j].LastSeen)
		})
		for _, r := range blocked[archiveCap:] {
			delete(s.records, r.Hash)
		}
	}
}

// judgeLocked applies the behavioural auto-block rules to a fingerprint that
// has not been proven human and is not already blocked. Callers hold s.mu.
func (s *botStore) judgeLocked(r *botRecord) {
	if r == nil || r.Blocked {
		return
	}
	// An operator-blocked ISP wins over the human flag: naming an ISP means
	// nothing from that network gets through, even a browser that passed
	// telemetry.
	if s.ispBlocked(r.ISP) {
		r.markBlocked(false, "isp")
		return
	}
	if r.Human || isLocalIP(r.LastIP) {
		return
	}
	switch {
	// A hosting ISP is a strong bot signal, but a first-hit block means a
	// scanner that loads the site once (Netcraft, a URL checker) only ever
	// sees the decoy. Wait until the fingerprint has actually been seen a
	// few times: a one-shot scanner gets a coherent first look, a loop is
	// still blocked on its second or third hit.
	case r.ISP != "" && isHostingISP(r.ISP) && r.Hits >= 2:
		r.markBlocked(true, "hosting")
	case r.Hits >= autoHitLimit:
		r.markBlocked(true, "high-hit")
	case len(r.Paths) >= autoPathLimit:
		r.markBlocked(true, "many-paths")
	case r.ISP != "" && isDatacenterISP(r.ISP) && r.Hits >= 3:
		r.markBlocked(true, "datacenter")
	}
}

// markBlocked flips a record to blocked and stamps the moment, so the bell
// rings once per block instead of on every later sighting.
func (r *botRecord) markBlocked(auto bool, reason string) {
	if !r.Blocked {
		r.BlockedAt = time.Now()
	}
	r.Blocked, r.Auto, r.Reason = true, auto, reason
}

// noteLureHit records that a blocked fingerprint asked for a live lure path.
func (s *botStore) noteLureHit(fp string) {
	if fp == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.records[fp]
	if !ok || !r.Blocked || r.AfterLure {
		return
	}
	r.AfterLure = true
	s.saveLocked()
}

// ispBlocked reports whether an ISP matches the operator's blocklist. Matching
// is a case-insensitive substring, so "amazon" covers "Amazon.com" and
// "Amazon Data Services".
func (s *botStore) ispBlocked(isp string) bool {
	isp = strings.ToLower(strings.TrimSpace(isp))
	if isp == "" {
		return false
	}
	for b := range s.blockedISPs {
		if strings.Contains(isp, b) {
			return true
		}
	}
	return false
}

func (s *botStore) saveISPsLocked() {
	if s.ispPath == "" {
		return
	}
	list := make([]string, 0, len(s.blockedISPs))
	for isp := range s.blockedISPs {
		list = append(list, isp)
	}
	sort.Strings(list)
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return
	}
	writeFileAtomic(s.ispPath, data, 0o600)
}

// recordPath remembers a distinct request path for a fingerprint and re-runs
// the behavioural rules. A crawler walks many paths; a visitor walks one lure
// and a handful of assets.
func (s *botStore) recordPath(fp, path string) {
	if fp == "" || path == "" || path == bgPath {
		return
	}
	// One sign-in page pulls a dozen CSS/JS/image files. Counting those as
	// distinct paths made a real browser look like a crawler, so only page
	// paths count towards the many-paths rule.
	if looksLikeAsset(path) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.records[fp]
	if !ok {
		return
	}
	for _, p := range r.Paths {
		if p == path {
			return
		}
	}
	if len(r.Paths) < autoPathsKept {
		r.Paths = append(r.Paths, path)
	}
	s.judgeLocked(r)
	s.saveLocked()
}

// recordTelemetry stores the last browser report for a fingerprint.
func (s *botStore) recordTelemetry(fp string, t bgTelemetry) {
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
	r.Webdriver = t.Webdriver
	r.Plugins = t.Plugins
	r.Langs = t.Langs
	r.Screen = t.Screen
	r.Timezone = t.Timezone
	s.judgeLocked(r)
	s.saveLocked()
}

// recordGeo attaches the resolved ISP and country to a fingerprint so a
// datacenter address can be auto-blocked.
func (s *botStore) recordGeo(fp, isp, country string) {
	if fp == "" || (isp == "" && country == "") {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.records[fp]
	if !ok {
		return
	}
	r.ISP, r.Country = isp, country
	s.judgeLocked(r)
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

// rescueHuman unblocks a fingerprint that just proved itself through the gate
// and marks it human, so the auto rules never block it again.
func (s *botStore) rescueHuman(fp string) {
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
	r.Blocked = false
	r.Auto = false
	r.Reason = ""
	r.AfterLure = false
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
	blocked, auto, human, afterLure := 0, 0, 0, 0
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
		if r.Blocked && r.AfterLure {
			afterLure++
		}
	}
	return list, map[string]int{"total": len(list), "blocked": blocked, "auto": auto, "human": human, "after_lure": afterLure}
}

// BotguardSetBlocked is the dashboard write.
func BotguardSetBlocked(fp string, blocked bool) bool { return botguard.SetBlocked(fp, blocked) }

// BotguardClearAuto removes every auto-block.
func BotguardClearAuto() int { return botguard.ClearAuto() }

// BotguardISPs returns the operator's blocked ISP patterns, sorted.
func BotguardISPs() []string {
	botguard.mu.RLock()
	defer botguard.mu.RUnlock()
	out := make([]string, 0, len(botguard.blockedISPs))
	for isp := range botguard.blockedISPs {
		out = append(out, isp)
	}
	sort.Strings(out)
	return out
}

// ISPCount is one hosting-provider suggestion with how many fingerprints it
// currently accounts for.
type ISPCount struct {
	ISP   string `json:"isp"`
	Count int    `json:"count"`
}

// BotguardSuggestedISPs lists hosting-provider ISPs seen in the fingerprints
// that are not blocked yet, most frequent first. Only ISPs already known to be
// datacenter networks are suggested, so residential providers never appear.
func BotguardSuggestedISPs() []ISPCount {
	botguard.mu.RLock()
	defer botguard.mu.RUnlock()
	counts := map[string]int{}
	for _, r := range botguard.records {
		if r == nil || r.ISP == "" || r.Blocked || r.Human || botguard.ispBlocked(r.ISP) {
			continue
		}
		if !isDatacenterISP(r.ISP) {
			continue
		}
		counts[strings.ToLower(strings.TrimSpace(r.ISP))]++
	}
	out := make([]ISPCount, 0, len(counts))
	for isp, n := range counts {
		out = append(out, ISPCount{ISP: isp, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].ISP < out[j].ISP
	})
	return out
}

// BotguardBlockHostingISPs adds every pure hosting ISP seen in the traffic to
// the operator blocklist in one call. Cloudflare/Akamai are skipped because a
// real victim can egress through them. Returns the ISPs added and how many
// records were blocked.
func BotguardBlockHostingISPs() ([]string, int) {
	s := botguard
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.blockedISPs == nil {
		s.blockedISPs = map[string]bool{}
	}
	added := make([]string, 0, 16)
	seen := map[string]bool{}
	for _, r := range s.records {
		if r == nil || r.ISP == "" || !isHostingISP(r.ISP) {
			continue
		}
		isp := strings.ToLower(strings.TrimSpace(r.ISP))
		if isp == "" || s.blockedISPs[isp] || seen[isp] {
			continue
		}
		seen[isp] = true
		s.blockedISPs[isp] = true
		added = append(added, isp)
	}
	affected := 0
	for _, r := range s.records {
		if r == nil || r.Blocked || !s.ispBlocked(r.ISP) {
			continue
		}
		r.markBlocked(false, "isp")
		affected++
	}
	sort.Strings(added)
	s.saveISPsLocked()
	s.saveLocked()
	return added, affected
}

// BotguardSetISP adds or removes an ISP pattern. Adding blocks every known
// fingerprint on that network right away; removing unblocks the ones that were
// blocked only because of the ISP rule. Returns how many records changed.
func BotguardSetISP(isp string, blocked bool) (int, bool) {
	isp = strings.ToLower(strings.TrimSpace(isp))
	if isp == "" {
		return 0, false
	}
	s := botguard
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.blockedISPs == nil {
		s.blockedISPs = map[string]bool{}
	}
	affected := 0
	if blocked {
		s.blockedISPs[isp] = true
		for _, r := range s.records {
			if r == nil || r.Blocked || !s.ispBlocked(r.ISP) {
				continue
			}
			r.markBlocked(false, "isp")
			affected++
		}
	} else {
		delete(s.blockedISPs, isp)
		for _, r := range s.records {
			if r == nil || !r.Blocked || r.Reason != "isp" {
				continue
			}
			r.Blocked, r.Reason = false, ""
			s.judgeLocked(r)
			affected++
		}
	}
	s.saveISPsLocked()
	s.saveLocked()
	return affected, true
}

// isFingerprintHash reports whether s looks like a stored fingerprint hash
// (hex, 16 chars from ja4Hash, but older or foreign exports may differ).
func isFingerprintHash(s string) bool {
	if len(s) < 8 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ParseBotguardHashes extracts fingerprint hashes from an exported botguard
// file. It accepts the TSV export, a plain list of hashes (one per line), or
// the JSON export.
func ParseBotguardHashes(text string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, 64)
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if !isFingerprintHash(h) || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "{") {
		var raw any
		if json.Unmarshal([]byte(trimmed), &raw) == nil {
			var walk func(any)
			walk = func(v any) {
				switch x := v.(type) {
				case string:
					add(x)
				case []any:
					for _, e := range x {
						walk(e)
					}
				case map[string]any:
					if h, ok := x["hash"].(string); ok {
						add(h)
					}
					for _, e := range x {
						walk(e)
					}
				}
			}
			walk(raw)
			if len(out) > 0 {
				return out
			}
		}
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		field := line
		if i := strings.IndexAny(line, "\t ,;"); i >= 0 {
			field = line[:i]
		}
		if strings.EqualFold(field, "hash") {
			continue
		}
		add(field)
	}
	return out
}

// BotguardBlockHashes blocks every hash in the list that is not blocked yet.
// Unknown hashes are recorded as pre-blocked so they are caught the first time
// they show up. Returns the hashes newly blocked and the count already blocked.
func BotguardBlockHashes(hashes []string) ([]string, int) {
	s := botguard
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	newly := make([]string, 0, len(hashes))
	already := 0
	for _, h := range hashes {
		h = strings.ToLower(strings.TrimSpace(h))
		if !isFingerprintHash(h) {
			continue
		}
		r, ok := s.records[h]
		if !ok {
			r = &botRecord{Hash: h, FirstSeen: now, LastSeen: now}
			s.records[h] = r
		}
		if r.Blocked {
			already++
			continue
		}
		r.markBlocked(false, "import")
		newly = append(newly, h)
	}
	s.saveLocked()
	return newly, already
}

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
	if fp != "" {
		botguard.recordPath(fp, r.URL.Path)
		go botguard.geoLookup(fp, ip)
	}
	if looksLikeBotUA(ua) {
		botguard.observe(fp, ip, ua, "user-agent", true)
		return true
	}
	if botguard.isBlocked(fp) {
		if e.knowsLurePath(stripPort(r.Host), r.URL.Path) {
			botguard.noteLureHit(fp)
		}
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

// knowsLurePath reports whether p is a live lure path for this campaign on
// host. A blocked fingerprint that carries it clicked a real link.
func (e *Engine) knowsLurePath(host, p string) bool {
	if !e.lureGateEnabled() {
		return false
	}
	if e.lures != nil && e.lures.HasPath(e.phishlet, host, p, e.domain, e.landingSub) {
		return true
	}
	if e.onLandingHost(host) {
		for _, re := range e.staticLures {
			if re.MatchString(p) {
				return true
			}
		}
	}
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
	botguard.recordTelemetry(fp, t)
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
