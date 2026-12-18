// ── proxy/telemetry.go ───────────────────────────────────────
package proxy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// Telemetry counts what the proxy did, not what the machine is doing.
//
// The dashboard answers "is the application healthy" — are lures being opened,
// are clicks reaching the gate, is traffic turning into captures, is anything
// erroring — rather than reporting CPU and disk on a box nobody is watching.
// Every counter is an atomic so the request path pays one increment and never
// takes a lock.
type Telemetry struct {
	started time.Time
	path    string

	Requests   atomic.Int64 // every request that reached an engine
	Authorized atomic.Int64 // requests that passed the lure gate
	Spoofed    atomic.Int64 // requests that got the decoy instead
	LureHits   atomic.Int64 // entries through a lure path (a link click)
	Clearance  atomic.Int64 // entries through a clearance cookie (a return)
	Unmatched  atomic.Int64 // requests for a host no campaign claims
	Posts      atomic.Int64 // POSTs, i.e. form submissions
	Errors     atomic.Int64 // upstream failures
	Visits     atomic.Int64 // arrivals with no victim cookie yet
	// lureProc counts lure entries since this process started. LureHits is
	// persisted all-time for the dashboard, but the health verdict compares
	// it against per-process pass/spoof counters, so it needs its own count.
	lureProc atomic.Int64

	// ring holds per-second request counts for the trailing minute, so the
	// panel can show a live rate instead of a lifetime average that never
	// moves. Slots are stamped because the ring wraps every 60 seconds.
	mu       sync.Mutex
	ring     [60]int64
	ringSec  [60]int64
	lureRing [60]int64
	lureSec  [60]int64
}

// TrafficPoint is one second of live traffic: requests and lure clicks that
// arrived in that second. The dashboard draws the last minute as a live graph.
type TrafficPoint struct {
	T     int64 `json:"t"`
	Req   int   `json:"req"`
	Click int   `json:"click"`
}

// Stats is the process-wide counter set. The proxy is one process serving one
// engine set, so a package-level instance keeps the wiring out of every
// constructor that already exists.
var Stats = NewTelemetry()

func NewTelemetry() *Telemetry {
	return &Telemetry{started: time.Now()}
}

// persisted is the slice of the counters that must survive a restart. Visits
// and lure hits are all-time totals — a dashboard that resets them every time
// the service is restarted is lying about how many people the campaign reached.
type persisted struct {
	Visits     int64 `json:"visits"`
	LureHits   int64 `json:"lure_hits"`
	Posts      int64 `json:"posts"`
	Authorized int64 `json:"authorized"`
	Spoofed    int64 `json:"spoofed"`
}

// Open points the telemetry at a state directory and restores the all-time
// totals. A missing or unreadable file just means the totals start at zero.
func (t *Telemetry) Open(dir string) {
	if dir == "" {
		return
	}
	t.path = filepath.Join(dir, "telemetry.json")
	data, err := os.ReadFile(t.path)
	if err != nil {
		return
	}
	var p persisted
	if json.Unmarshal(data, &p) != nil {
		return
	}
	t.Visits.Store(p.Visits)
	t.LureHits.Store(p.LureHits)
	t.Posts.Store(p.Posts)
	t.Authorized.Store(p.Authorized)
	t.Spoofed.Store(p.Spoofed)
}

// flush writes the all-time totals. Called on every increment of a persisted
// counter; the file is three integers, so the cost is a single small write.
func (t *Telemetry) flush() {
	if t.path == "" {
		return
	}
	data, err := json.Marshal(persisted{
		Visits:     t.Visits.Load(),
		LureHits:   t.LureHits.Load(),
		Posts:      t.Posts.Load(),
		Authorized: t.Authorized.Load(),
		Spoofed:    t.Spoofed.Load(),
	})
	if err != nil {
		return
	}
	os.WriteFile(t.path, data, 0o600)
}

// Request counts a request and files it in the rate ring.
func (t *Telemetry) Request() {
	t.Requests.Add(1)
	sec := time.Now().Unix()
	slot := sec % 60
	t.mu.Lock()
	if t.ringSec[slot] != sec {
		t.ringSec[slot] = sec
		t.ring[slot] = 0
	}
	t.ring[slot]++
	t.mu.Unlock()
}

func (t *Telemetry) Pass()  { t.Authorized.Add(1); t.flush() }
func (t *Telemetry) Spoof() { t.Spoofed.Add(1); t.flush() }
func (t *Telemetry) Clear() { t.Clearance.Add(1) }
func (t *Telemetry) Miss()  { t.Unmatched.Add(1) }
func (t *Telemetry) Fail()  { t.Errors.Add(1) }

func (t *Telemetry) Lure() {
	t.LureHits.Add(1)
	t.lureProc.Add(1)
	sec := time.Now().Unix()
	slot := sec % 60
	t.mu.Lock()
	if t.lureSec[slot] != sec {
		t.lureSec[slot] = sec
		t.lureRing[slot] = 0
	}
	t.lureRing[slot]++
	t.mu.Unlock()
	t.flush()
}
func (t *Telemetry) Post() { t.Posts.Add(1); t.flush() }
func (t *Telemetry) Visit() {
	t.Visits.Add(1)
	t.flush()
}

// rateLocked averages the trailing minute of the ring. Callers hold t.mu.
func (t *Telemetry) rateLocked(now time.Time) float64 {
	sec := now.Unix()
	var sum int64
	for i := 0; i < 60; i++ {
		if sec-t.ringSec[i] < 60 {
			sum += t.ring[i]
		}
	}
	return float64(sum) / 60
}

// Traffic returns the trailing minute, one point per second, oldest first.
// Seconds with no traffic are zero-filled so the graph always spans the full
// window and the line drops to zero instead of stretching across a gap.
func (t *Telemetry) Traffic() []TrafficPoint {
	now := time.Now().Unix()
	out := make([]TrafficPoint, 60)
	t.mu.Lock()
	for i := 0; i < 60; i++ {
		sec := now - int64(59-i)
		slot := sec % 60
		p := TrafficPoint{T: sec}
		if t.ringSec[slot] == sec {
			p.Req = int(t.ring[slot])
		}
		if t.lureSec[slot] == sec {
			p.Click = int(t.lureRing[slot])
		}
		out[i] = p
	}
	t.mu.Unlock()
	return out
}

// TrafficRates is the current requests-per-second and clicks-per-second,
// averaged over the last five seconds so a single quiet second does not read
// as zero.
func (t *Telemetry) TrafficRates() (req, click float64) {
	now := time.Now().Unix()
	t.mu.Lock()
	for i := int64(0); i < 5; i++ {
		sec := now - i
		slot := sec % 60
		if t.ringSec[slot] == sec {
			req += float64(t.ring[slot])
		}
		if t.lureSec[slot] == sec {
			click += float64(t.lureRing[slot])
		}
	}
	t.mu.Unlock()
	return req / 5, click / 5
}

// Snapshot is the flat, JSON-ready view the dashboard renders.
type Snapshot struct {
	Uptime     int     `json:"uptime"`
	Requests   int64   `json:"requests"`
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
	Health     string  `json:"health"`
	// HealthReason says why the verdict is what it is, so "Degraded" is never a
	// dead end for the operator.
	HealthReason string `json:"health_reason"`
}

// Snapshot reads every counter once and derives the two rates and the health
// verdict. Health is deliberately blunt: a proxy that answers nothing is idle,
// one that errors on more than a twentieth of its traffic is degraded, and one
// that serves every visitor a decoy is degraded too — that is a dead lure, not
// a healthy gate.
func (t *Telemetry) Snapshot() Snapshot {
	now := time.Now()
	t.mu.Lock()
	rate := t.rateLocked(now)
	t.mu.Unlock()

	reqs := t.Requests.Load()
	passed := t.Authorized.Load()
	errs := t.Errors.Load()
	spoofed := t.Spoofed.Load()

	s := Snapshot{
		Uptime:     int(now.Sub(t.started).Seconds()),
		Requests:   reqs,
		Authorized: passed,
		Spoofed:    spoofed,
		LureHits:   t.LureHits.Load(),
		Clearance:  t.Clearance.Load(),
		Unmatched:  t.Unmatched.Load(),
		Posts:      t.Posts.Load(),
		Errors:     errs,
		Visits:     t.Visits.Load(),
		Rate:       rate,
	}
	if reqs > 0 {
		s.PassRate = float64(passed) / float64(reqs) * 100
		s.ErrorRate = float64(errs) / float64(reqs) * 100
	}
	lures := t.lureProc.Load()
	switch {
	case reqs == 0:
		s.Health = "idle"
		s.HealthReason = "no traffic yet"
	case s.ErrorRate > 5:
		s.Health = "degraded"
		s.HealthReason = fmt.Sprintf("%.1f%% of requests failed upstream (%d of %d)", s.ErrorRate, errs, reqs)
	case passed == 0 && spoofed > 0 && lures > 0:
		// Links were opened but not one arrival cleared the gate: the lure is
		// dead or the clearance cookie is not sticking.
		s.Health = "degraded"
		s.HealthReason = fmt.Sprintf("%d lure click%s, none passed the gate", lures, pluralS(lures))
	case passed == 0 && spoofed > 0:
		// Only scanners and bots so far: the gate is doing its job.
		s.Health = "healthy"
		s.HealthReason = "no lure clicks yet, decoys served to non-lure traffic"
	default:
		s.Health = "healthy"
		s.HealthReason = fmt.Sprintf("%d of %d requests passed the gate", passed, reqs)
	}
	return s
}

func pluralS(n int64) string {
	if n == 1 {
		return ""
	}
	return "s"
}
