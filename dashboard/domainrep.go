package dashboard

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"ravager/proxy"
)

// Google Safe Browsing publishes a per-site status through the Transparency
// Report endpoint. It needs no API key and returns the same verdict Chrome
// uses for its red interstitial, with the threat categories broken out.
const (
	domainRepAPI = "https://transparencyreport.google.com/transparencyreport/api/v3/safebrowsing/status"
)

// The interval, delay and endpoint are package variables so tests can drive the
// monitor without waiting on wall-clock time or touching the real API.
var (
	domainRepPath       = filepath.Join("data", "domainrep.json")
	domainRepEndpoint   = domainRepAPI
	domainRepInterval   = 15 * time.Minute
	domainRepFirstDelay = 10 * time.Second
	domainRepPause      = 1500 * time.Millisecond
	domainRepClient     = &http.Client{
		Timeout: 12 * time.Second,
		// A throttled query redirects to a Google "sorry" page. Following it
		// would yield HTML with status 200, so stop at the redirect and let the
		// caller record an error instead of misreading a rate limit as clean.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
)

// domainRep is the reputation verdict for one hostname.
type domainRep struct {
	Domain     string    `json:"domain"`
	Flagged    bool      `json:"flagged"`
	Code       int       `json:"code,omitempty"`
	Malware    bool      `json:"malware,omitempty"`
	Unwanted   bool      `json:"unwanted,omitempty"`
	Phishing   bool      `json:"phishing,omitempty"`
	Categories []string  `json:"categories,omitempty"`
	Checked    time.Time `json:"checked"`
	Since      time.Time `json:"since,omitempty"`
	Error      string    `json:"error,omitempty"`
}

// parseSafeBrowsingReport decodes the JSON array behind the )]}' prefix. The
// row layout is ["sb.ssr", code, malware, unwanted, phishing, ?, ?, checkedMs,
// site, ?]. Code 2 or 3 (or any category boolean) means the site is listed.
func parseSafeBrowsingReport(body []byte) (domainRep, error) {
	s := strings.TrimSpace(string(body))
	s = strings.TrimSpace(strings.TrimPrefix(s, ")]}'"))
	var rows [][]json.RawMessage
	if err := json.Unmarshal([]byte(s), &rows); err != nil {
		return domainRep{}, fmt.Errorf("safe browsing response not json")
	}
	if len(rows) == 0 || len(rows[0]) < 5 {
		return domainRep{}, fmt.Errorf("safe browsing response too short")
	}
	row := rows[0]
	var key string
	if err := json.Unmarshal(row[0], &key); err != nil || key != "sb.ssr" {
		return domainRep{}, fmt.Errorf("safe browsing response has unexpected key")
	}
	var code int
	_ = json.Unmarshal(row[1], &code)
	var malware, unwanted, phishing bool
	_ = json.Unmarshal(row[2], &malware)
	_ = json.Unmarshal(row[3], &unwanted)
	_ = json.Unmarshal(row[4], &phishing)
	rep := domainRep{
		Code:     code,
		Malware:  malware,
		Unwanted: unwanted,
		Phishing: phishing,
	}
	if malware {
		rep.Categories = append(rep.Categories, "malware")
	}
	if unwanted {
		rep.Categories = append(rep.Categories, "unwanted software")
	}
	if phishing {
		rep.Categories = append(rep.Categories, "phishing / deceptive site")
	}
	if malware || unwanted || phishing || code == 2 || code == 3 {
		rep.Flagged = true
	}
	if rep.Flagged && len(rep.Categories) == 0 {
		rep.Categories = append(rep.Categories, "listed")
	}
	return rep, nil
}

// checkDomainRep queries the Transparency Report for one hostname. Errors are
// returned in the verdict instead of failing the whole cycle, so one throttled
// lookup never clears the last known verdict on the other domains.
func checkDomainRep(host string) domainRep {
	host = normalizeHost(host)
	now := time.Now().UTC()
	rep := domainRep{Domain: host, Checked: now}
	req, err := http.NewRequest(http.MethodGet, domainRepEndpoint+"?site="+url.QueryEscape(host), nil)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36")
	req.Header.Set("Accept", "application/json")
	resp, err := domainRepClient.Do(req)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	if resp.StatusCode != http.StatusOK {
		rep.Error = fmt.Sprintf("safe browsing api %d", resp.StatusCode)
		return rep
	}
	parsed, err := parseSafeBrowsingReport(body)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	parsed.Domain = host
	parsed.Checked = now
	return parsed
}

func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	if h == "" || strings.ContainsAny(h, " /:@") {
		return ""
	}
	return h
}

// domainRepStore keeps the latest verdict per hostname and mirrors it to disk
// so a restart does not forget a flagged domain or re-alert on every boot.
type domainRepStore struct {
	mu   sync.RWMutex
	reps map[string]domainRep
	path string
}

func newDomainRepStore(path string) *domainRepStore {
	d := &domainRepStore{reps: make(map[string]domainRep), path: path}
	if path == "" {
		return d
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return d
	}
	var list []domainRep
	if json.Unmarshal(data, &list) != nil {
		return d
	}
	for _, r := range list {
		if h := normalizeHost(r.Domain); h != "" {
			r.Domain = h
			d.reps[h] = r
		}
	}
	return d
}

func (d *domainRepStore) get(host string) (domainRep, bool) {
	host = normalizeHost(host)
	d.mu.RLock()
	defer d.mu.RUnlock()
	r, ok := d.reps[host]
	return r, ok
}

func (d *domainRepStore) put(r domainRep) {
	r.Domain = normalizeHost(r.Domain)
	if r.Domain == "" {
		return
	}
	d.mu.Lock()
	d.reps[r.Domain] = r
	d.saveLocked()
	d.mu.Unlock()
}

func (d *domainRepStore) saveLocked() {
	if d.path == "" {
		return
	}
	list := make([]domainRep, 0, len(d.reps))
	for _, r := range d.reps {
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Domain < list[j].Domain })
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(d.path), 0o755); err != nil && filepath.Dir(d.path) != "." {
		return
	}
	os.WriteFile(d.path, data, 0o600)
}

func (d *domainRepStore) snapshot() []domainRep {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]domainRep, 0, len(d.reps))
	for _, r := range d.reps {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out
}

// StartDomainMonitor polls Google Safe Browsing for every phish domain and
// sends a Telegram alert when a domain flips to flagged (and once when it
// clears). The first pass runs shortly after boot; then every 15 minutes.
func StartDomainMonitor(s *Server) {
	if s == nil || s.rep == nil {
		return
	}
	go func() {
		first := time.NewTimer(domainRepFirstDelay)
		defer first.Stop()
		tick := time.NewTicker(domainRepInterval)
		defer tick.Stop()
		for {
			select {
			case <-first.C:
				s.checkDomains()
			case <-tick.C:
				s.checkDomains()
			}
		}
	}()
}

// phishDomains returns every host the campaign sends people to: each campaign
// domain plus the custom subdomain hosts of its lures. The default landing
// host is login.<domain>, whose reputation follows the base domain already in
// this list, so it does not need a separate query.
func (s *Server) phishDomains() []string {
	seen := map[string]bool{}
	add := func(h string) {
		if h := normalizeHost(h); h != "" {
			seen[h] = true
		}
	}
	if s.mgr != nil {
		if cs := s.mgr.Campaigns(); cs != nil {
			for _, c := range cs.List() {
				domain := strings.TrimSpace(c.Domain)
				if domain == "" {
					if p := s.mgr.Phishlet(c.Name()); p != nil {
						domain = p.PhishDomain
					}
				}
				add(domain)
			}
		}
		if set := s.mgr.Set(); set != nil {
			for _, d := range set.Domains() {
				add(d)
			}
		}
	}
	if s.lures != nil && s.mgr != nil {
		if cs := s.mgr.Campaigns(); cs != nil {
			for _, l := range s.lures.List() {
				if l.Sub == "" {
					continue
				}
				c, ok := cs.Get(l.Phishlet)
				if !ok || strings.TrimSpace(c.Domain) == "" {
					continue
				}
				add(strings.ToLower(l.Sub) + "." + strings.ToLower(strings.TrimSpace(c.Domain)))
			}
		}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// checkDomains runs one full monitoring pass. It is serialized so a manual
// check and the background ticker cannot double-send an alert.
func (s *Server) checkDomains() {
	if s == nil || s.rep == nil {
		return
	}
	s.repCheckMu.Lock()
	defer s.repCheckMu.Unlock()
	for i, host := range s.phishDomains() {
		if i > 0 && domainRepPause > 0 {
			time.Sleep(domainRepPause)
		}
		s.checkDomain(host)
	}
}

func (s *Server) checkDomain(host string) domainRep {
	prev, had := s.rep.get(host)
	fresh := checkDomainRep(host)
	if fresh.Error != "" {
		log.Printf("[RAVAGER] domain reputation %s: %s", host, fresh.Error)
		// A failed lookup must not erase a known verdict. Keep the previous
		// state and only note that the latest poll failed.
		if had {
			prev.Error = fresh.Error
			prev.Checked = fresh.Checked
			s.rep.put(prev)
			return prev
		}
		s.rep.put(fresh)
		return fresh
	}
	if fresh.Flagged {
		if had && prev.Flagged && !prev.Since.IsZero() {
			fresh.Since = prev.Since
		} else {
			fresh.Since = fresh.Checked
		}
	}
	s.rep.put(fresh)
	switch {
	case fresh.Flagged && (!had || !prev.Flagged):
		log.Printf("[RAVAGER] domain reputation: %s FLAGGED (%s)", host, strings.Join(fresh.Categories, ", "))
		s.store.NotifyTelegram(proxy.FmtDomainFlagged(proxy.DomainAlert{
			Domain:     host,
			Categories: fresh.Categories,
			Checked:    fresh.Checked,
		}))
	case !fresh.Flagged && had && prev.Flagged:
		log.Printf("[RAVAGER] domain reputation: %s CLEARED", host)
		s.store.NotifyTelegram(proxy.FmtDomainRecovered(proxy.DomainAlert{
			Domain:  host,
			Checked: fresh.Checked,
		}))
	}
	return fresh
}

// domainRepFor returns a copy of the latest verdict for one host, or nil when
// no check has run yet.
func (s *Server) domainRepFor(host string) *domainRep {
	if s == nil || s.rep == nil {
		return nil
	}
	r, ok := s.rep.get(host)
	if !ok {
		return nil
	}
	return &r
}

// handleDomainRepGet returns the cached verdicts without touching the network.
func (s *Server) handleDomainRepGet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.rep == nil {
		json.NewEncoder(w).Encode([]domainRep{})
		return
	}
	json.NewEncoder(w).Encode(s.rep.snapshot())
}

// handleDomainRepCheck forces one monitoring pass and returns the verdicts.
func (s *Server) handleDomainRepCheck(w http.ResponseWriter, r *http.Request) {
	if s.rep == nil {
		http.Error(w, "domain monitor unavailable", http.StatusServiceUnavailable)
		return
	}
	s.checkDomains()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(s.rep.snapshot())
}
