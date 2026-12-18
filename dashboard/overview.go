// ── dashboard/overview.go ────────────────────────────────────
package dashboard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"ravager/proxy"
)

// startedAt stamps the process start so the dashboard can report uptime.
var startedAt = time.Now()

const (
	dashboardVersion = "3.2.0"
	dashboardEdition = ""
)

// campaignRow is one campaign as the dashboard sees it.
type campaignRow struct {
	Name    string `json:"name"`
	Domain  string `json:"domain"`
	Enabled bool   `json:"enabled"`
	Live    bool   `json:"live"`
	Hosts   int    `json:"hosts"`
}

// layerRow is one pipeline stage of a phishlet: what it does, and whether the
// campaign carrying it is currently serving.
type layerRow struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// point is one hour of the session analytics chart.
type point struct {
	Label    string `json:"label"`
	Time     string `json:"time"`
	Captured int    `json:"captured"`
	Unique   int    `json:"unique"`
}

// geoPoint is one captured session placed on the world map. Only sessions
// whose IP resolved to coordinates are sent; the map draws what it is given.
type geoPoint struct {
	ID       string  `json:"id"`
	Lat      float64 `json:"lat"`
	Lon      float64 `json:"lon"`
	City     string  `json:"city"`
	Country  string  `json:"country"`
	CC       string  `json:"cc"`
	IP       string  `json:"ip"`
	ISP      string  `json:"isp"`
	Username string  `json:"username"`
	Password string  `json:"password"`
	Phishlet string  `json:"phishlet"`
	LastSeen string  `json:"last_seen"`
	FirstSeen string `json:"first_seen"`
	Tokens   int     `json:"tokens"`
}

// systemInfo is the System Overview panel. It reports what the application
// did — links opened, links clicked, gate decisions, captures — plus the two
// process numbers an operator actually needs when something looks wrong: heap
// and goroutines. It is not a VPS dashboard.
type systemInfo struct {
	// Application health.
	Health       string `json:"health"`
	HealthReason string `json:"health_reason"`
	Requests     int64  `json:"requests"`
	Authorized int64   `json:"authorized"`
	Spoofed    int64   `json:"spoofed"`
	LureHits   int64   `json:"lure_hits"`
	Clearance  int64   `json:"clearance"`
	Unmatched  int64   `json:"unmatched"`
	Posts      int64   `json:"posts"`
	Errors     int64   `json:"errors"`
	Visits     int64   `json:"visits"`
	Rate       float64 `json:"rate"`
	PassRate   float64 `json:"pass_rate"`
	ErrorRate  float64 `json:"error_rate"`

	// Process facts, kept because they answer "is it wedged".
	Go         string  `json:"go"`
	Goroutines int     `json:"goroutines"`
	HeapMB     float64 `json:"heap_mb"`
	SysMB      float64 `json:"sys_mb"`
	DataMB     float64 `json:"data_mb"`
	Hostname   string  `json:"hostname"`
}

// dirSize sums the bytes under path so the panel can show what the store costs.
func dirSize(path string) int64 {
	var total int64
	filepath.WalkDir(path, func(_ string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}

// readSystem samples the process once per overview request and folds in the
// proxy's own counters, so the panel describes the application rather than the
// box it happens to be running on.
func readSystem() systemInfo {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	host, _ := os.Hostname()
	mb := func(b uint64) float64 { return float64(b) / (1 << 20) }
	t := proxy.Stats.Snapshot()
	return systemInfo{
		Health:       t.Health,
		HealthReason: t.HealthReason,
		Requests:     t.Requests,
		Authorized: t.Authorized,
		Spoofed:    t.Spoofed,
		LureHits:   t.LureHits,
		Clearance:  t.Clearance,
		Unmatched:  t.Unmatched,
		Posts:      t.Posts,
		Errors:     t.Errors,
		Visits:     t.Visits,
		Rate:       t.Rate,
		PassRate:   t.PassRate,
		ErrorRate:  t.ErrorRate,
		Go:         runtime.Version(),
		Goroutines: runtime.NumGoroutine(),
		HeapMB:     mb(m.HeapAlloc),
		SysMB:      mb(m.Sys),
		DataMB:     float64(dirSize("data")) / (1 << 20),
		Hostname:   host,
	}
}

// overview is everything the landing page renders in one request, so the
// dashboard paints once instead of firing six calls on load.
type overview struct {
	Campaigns []campaignRow   `json:"campaigns"`
	Layers    []layerRow      `json:"layers"`
	Series    []point         `json:"series"`
	Traffic   []proxy.TrafficPoint `json:"traffic"`
	RateReq   float64         `json:"rate_req"`
	RateClick float64         `json:"rate_click"`
	Geo       []geoPoint      `json:"geo"`
	Stats     map[string]int  `json:"stats"`
	Recent    []*proxy.Victim `json:"recent"`
	Domains   []string        `json:"domains"`
	Uptime    int             `json:"uptime"`
	Version   string          `json:"version"`
	Edition   string          `json:"edition"`
	Range     string          `json:"range"`
	Now       string          `json:"now"`
	System    systemInfo      `json:"system"`
}

// chartWindow is one selectable span of the analytics chart: how many buckets
// it draws and how wide each bucket is.
type chartWindow struct {
	Buckets int
	Size    time.Duration
}

// bucketLabel formats a bucket start to fit the width the axis gives it.
func bucketLabel(t time.Time, size time.Duration) string {
	switch {
	case size >= 24*time.Hour:
		return t.Format("Jan 2")
	case size >= 6*time.Hour:
		return t.Format("Jan 2 15h")
	default:
		return t.Format("15:04")
	}
}

// bucketize walks the live victim store once and fills the analytics buckets.
//
// The chart used to read data/captures.jsonl, which nothing has written since
// the notification bell moved to the store — so the chart was permanently
// empty and "captures today" was always zero. The store is the only place a
// capture actually lands, so it is the only honest source.
//
// A victim counts once per bucket it was seen in, and "unique" is the number
// of distinct victims in that bucket. The trailing-24h count is by first_seen,
// which is what "captured today" means.
func bucketize(victims []*proxy.Victim, now time.Time, win chartWindow) ([]point, int, int) {
	if win.Buckets <= 0 || win.Size <= 0 {
		win = chartWindow{Buckets: 24, Size: time.Hour}
	}
	pts := make([]point, win.Buckets)
	seen := make([]map[string]struct{}, win.Buckets)
	for i := range pts {
		t := now.Truncate(win.Size).Add(-time.Duration(win.Buckets-1-i) * win.Size)
		pts[i] = point{Label: bucketLabel(t, win.Size), Time: t.Format(time.RFC3339)}
		seen[i] = make(map[string]struct{})
	}

	dayAgo := now.Add(-24 * time.Hour)
	cur := now.Truncate(win.Size)
	last24 := 0
	for _, v := range victims {
		if v == nil {
			continue
		}
		if v.FirstSeen.After(dayAgo) {
			last24++
		}
		// A session is drawn at the hour it was last active, which is what an
		// operator reads the chart for: when the traffic actually arrived.
		ts := v.LastSeen
		if ts.IsZero() {
			ts = v.FirstSeen
		}
		if ts.IsZero() {
			continue
		}
		idx := win.Buckets - 1 - int(cur.Sub(ts.Truncate(win.Size))/win.Size)
		if idx < 0 || idx >= win.Buckets {
			continue
		}
		pts[idx].Captured++
		seen[idx][v.ID] = struct{}{}
	}
	for i := range pts {
		pts[i].Unique = len(seen[i])
	}
	return pts, len(victims), last24
}

// count renders "3 hosts" / "1 host".
func count(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	if strings.HasSuffix(word, "s") {
		return strconv.Itoa(n) + " " + word + "es"
	}
	return strconv.Itoa(n) + " " + word + "s"
}

// buildLayers flattens each campaign's phishlet into the pipeline stages it
// actually runs, which is what the Layers page and panel list.
func buildLayers(configs map[string]*proxy.Phishlet, campaigns map[string]campaignRow) []layerRow {
	names := make([]string, 0, len(configs))
	for name := range configs {
		names = append(names, name)
	}
	sort.Strings(names)

	rows := make([]layerRow, 0, len(names)*4)
	for _, name := range names {
		p := configs[name]
		if p == nil {
			continue
		}
		campaign, known := campaigns[name]
		status := "Idle"
		if known && campaign.Live {
			status = "Active"
		}
		add := func(kind, detail string) {
			rows = append(rows, layerRow{Name: name, Type: kind, Status: status, Detail: detail})
		}
		if len(p.ProxyHosts) > 0 {
			add("Proxy", count(len(p.ProxyHosts), "host"))
		}
		captureRules := len(p.Capture.Cookies) + len(p.Capture.Tokens.Requests) + len(p.Capture.Tokens.Responses)
		if captureRules > 0 {
			add("Capture", count(captureRules, "rule"))
		}
		if n := len(p.Rewrite.Rules) + len(p.Rewrite.URLs); n > 0 {
			add("Rewrite", count(n, "pass"))
		}
		if n := len(p.Intercept.Requests); n > 0 {
			add("Intercept", count(n, "rule"))
		}
		if n := len(p.Lures); n > 0 {
			add("Lure Gate", count(n, "glob"))
		}
		if p.Webhook.URL != "" {
			add("Webhook", "configured")
		}
	}
	return rows
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	live := make(map[string]bool)
	hosts := make(map[string]int)
	var domains []string
	if set := s.mgr.Set(); set != nil {
		for _, e := range set.Engines() {
			live[e.Name()] = true
			hosts[e.Name()] = len(e.Hosts())
		}
		domains = set.Domains()
		sort.Strings(domains)
	}

	camps := s.mgr.Campaigns().List()
	rows := make([]campaignRow, 0, len(camps))
	if len(camps) == 0 {
		// A campaign can be live without a saved record when the command line
		// seeded it, so the live set is surfaced on its own.
		for _, e := range s.mgr.Set().Engines() {
			rows = append(rows, campaignRow{Name: e.Name(), Domain: e.Domain(), Enabled: true, Live: true, Hosts: len(e.Hosts())})
		}
	} else {
		for _, c := range camps {
			rows = append(rows, campaignRow{
				Name:    c.Name(),
				Domain:  c.Domain,
				Enabled: c.Enabled,
				Live:    live[c.Name()],
				Hosts:   hosts[c.Name()],
			})
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })

	byName := make(map[string]campaignRow, len(rows))
	for _, row := range rows {
		byName[row.Name] = row
	}
	layers := buildLayers(s.mgr.Configs(), byName)

	now := time.Now()
	win := chartWindow{Buckets: 24, Size: time.Hour}
	rangeKey := r.URL.Query().Get("range")
	switch rangeKey {
	case "7d":
		win = chartWindow{Buckets: 28, Size: 6 * time.Hour}
	case "30d":
		win = chartWindow{Buckets: 30, Size: 24 * time.Hour}
	default:
		rangeKey = "24h"
	}
	victims := s.store.GetVictims()
	series, captures, captures24 := bucketize(victims, now, win)

	// Sessions with coordinates, newest first, capped so a huge store cannot
	// bloat the overview payload. The map only needs the recent picture.
	geo := make([]geoPoint, 0, 64)
	for _, v := range victims {
		if v == nil || (v.Lat == 0 && v.Lon == 0) {
			continue
		}
		geo = append(geo, geoPoint{
			ID: v.ID, Lat: v.Lat, Lon: v.Lon, City: v.City, Country: v.Country, CC: v.CountryCode,
			IP: v.IP, ISP: v.ISP, Username: v.Username, Password: v.Password, Phishlet: v.Phishlet,
			LastSeen: v.LastSeen.Format(time.RFC3339), FirstSeen: v.FirstSeen.Format(time.RFC3339),
			Tokens: len(v.Tokens),
		})
		if len(geo) >= 400 {
			break
		}
	}

	lures := s.lures.List()
	activeLures := 0
	for _, l := range lures {
		if l.Active(now) {
			activeLures++
		}
	}

	activeLayers := 0
	for _, l := range layers {
		if l.Status == "Active" {
			activeLayers++
		}
	}

	stats := map[string]int{
		"campaigns":     len(rows),
		"live":          len(live),
		"layers":        len(layers),
		"active_layers": activeLayers,
		"domains":       len(domains),
		"victims":       len(victims),
		"captures":      captures,
		"captures24":    captures24,
		"lures":         len(lures),
		"active_lures":  activeLures,
		"urls":          len(domains) + len(lures),
		"visits":        int(proxy.Stats.Visits.Load()),
		"lure_hits":     int(proxy.Stats.LureHits.Load()),
		"requests":      int(proxy.Stats.Requests.Load()),
		"geo_points":    len(geo),
	}
	if _, bc := proxy.BotguardList(); bc != nil {
		stats["auto_blocked"] = bc["auto"]
	}

	// Five is what the dashboard panel shows; sending more just makes the
	// payload bigger for rows nobody renders. GetVictims returns newest first,
	// so the head of the slice is the most recent capture.
	recent := make([]*proxy.Victim, 0, 5)
	for i := 0; i < len(victims) && len(recent) < 5; i++ {
		recent = append(recent, victims[i])
	}

	rateReq, rateClick := proxy.Stats.TrafficRates()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(overview{
		Campaigns: rows,
		Layers:    layers,
		Series:    series,
		Traffic:   proxy.Stats.Traffic(),
		RateReq:   rateReq,
		RateClick: rateClick,
		Geo:       geo,
		Stats:     stats,
		Recent:    recent,
		Domains:   domains,
		Uptime:    int(time.Since(startedAt).Seconds()),
		Version:   dashboardVersion,
		Edition:   dashboardEdition,
		Range:     rangeKey,
		Now:       now.Format(time.RFC3339),
		System:    readSystem(),
	})
}

// handleCampaignUpdate enables or disables a campaign, retargets its domain, or
// both. Each change rebuilds the live engine set.
func (s *Server) handleCampaignUpdate(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req struct {
		Enabled  *bool   `json:"enabled"`
		Domain   *string `json:"domain"`
		Redirect *string `json:"redirect"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.Domain != nil {
		if err := s.mgr.SetDomain(name, *req.Domain); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	if req.Enabled != nil {
		if err := s.mgr.Enable(name, *req.Enabled); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	if req.Redirect != nil {
		if err := s.setLandingPage(name, *req.Redirect); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}

// setLandingPage rewrites redirect_url inside the campaign's phishlet file and
// rebuilds the engine set, so a change made in the dashboard is live on the
// next capture without a restart or a flag.
//
// The edit happens on the text, not through a decode/encode round trip: these
// files carry hand-tuned localised button labels, and re-marshalling them
// replaces any byte sequence Go considers invalid UTF-8 with U+FFFD. Replacing
// the one value in place leaves every other byte where the operator put it.
func (s *Server) setLandingPage(name, raw string) error {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("landing page must be an absolute http:// or https:// URL")
		}
	}

	file := filepath.Join(s.mgr.Campaigns().Dir(), name+".json")
	body, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("phishlet %s: %w", name, err)
	}
	value, err := json.Marshal(raw)
	if err != nil {
		return err
	}

	text := string(body)
	if loc := landingKeyRE.FindStringIndex(text); loc != nil {
		text = text[:loc[0]] + `"redirect_url": ` + string(value) + text[loc[1]:]
	} else {
		end := strings.LastIndex(text, "}")
		if end < 0 {
			return fmt.Errorf("phishlet %s: malformed JSON", name)
		}
		head := strings.TrimRight(text[:end], " \t\r\n")
		if strings.HasSuffix(head, "{") {
			text = head + `"redirect_url": ` + string(value) + "\n" + text[end:]
		} else {
			text = head + ",\n  " + `"redirect_url": ` + string(value) + "\n" + text[end:]
		}
	}

	var check map[string]json.RawMessage
	if err := json.Unmarshal(proxy.StripJSONComments([]byte(text)), &check); err != nil {
		return fmt.Errorf("phishlet %s: edit would produce invalid JSON: %w", name, err)
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		return err
	}

	var domain string
	var enabled bool
	for _, c := range s.mgr.Campaigns().List() {
		if c.Name() == name {
			domain, enabled = c.Domain, c.Enabled
		}
	}
	return s.mgr.AddCampaign(name, domain, enabled)
}

// landingKeyRE matches the redirect_url key and its string value, quotes and
// escapes included.
var landingKeyRE = regexp.MustCompile(`"redirect_url"\s*:\s*"(?:[^"\\]|\\.)*"`)
