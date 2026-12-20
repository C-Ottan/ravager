package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A gated lure is reached through the gate page, which redirects to a fresh
// random path carrying ?_hc=<token>. The lure's own path never appears in the
// request, so nothing counted the arrival and the Lures page stayed at 0 hits.
func TestGateClickCountsAsLureHit(t *testing.T) {
	ls := NewLureStore("")
	l, err := ls.AddWithSub("t", "", "/o365-abc", "")
	if err != nil {
		t.Fatal(err)
	}
	ls.SetGate(l.ID, "https://verify.example")
	e := gateTestEngine(t, ls)

	token, path := mintGateToken(l.ID)
	r := httptest.NewRequest(http.MethodGet, "https://login.t.local"+path+"?_hc="+token, nil)
	r.Header.Set("Sec-Fetch-Dest", "document")
	e.handleGateToken(httptest.NewRecorder(), r)

	got := ls.Get(l.ID)
	if got.Hits != 1 {
		t.Fatalf("hits = %d, want 1", got.Hits)
	}
	if got.LastHit.IsZero() || time.Since(got.LastHit) > time.Minute {
		t.Fatalf("last_hit = %v, want now", got.LastHit)
	}
}

// An ungated lure is hit once per arrival: the human gate check and the
// authorization check both look the lure up, and only the arrival counts.
func TestUngatedLureCountsOneHitPerArrival(t *testing.T) {
	ls := NewLureStore("")
	l, err := ls.AddWithSub("t", "", "/plain-abc", "")
	if err != nil {
		t.Fatal(err)
	}
	e := gateTestEngine(t, ls)

	r := httptest.NewRequest(http.MethodGet, "https://login.t.local/plain-abc", nil)
	r.Header.Set("Sec-Fetch-Dest", "document")
	e.handleHumanGate(httptest.NewRecorder(), r)
	if ok, viaLure := e.authorized(r); !ok || !viaLure {
		t.Fatalf("authorized = %v/%v, want true/true", ok, viaLure)
	}

	if got := ls.Get(l.ID); got.Hits != 1 {
		t.Fatalf("hits = %d, want 1", got.Hits)
	}
}

// Match is a pure lookup: calling it must not move the counter.
func TestMatchDoesNotCountHits(t *testing.T) {
	ls := NewLureStore("")
	l, _ := ls.AddWithSub("t", "", "/plain-abc", "")
	if got := ls.Match("t", "login.t.local", "/plain-abc", "t.local", "login"); got == nil {
		t.Fatal("lure did not match")
	}
	if got := ls.Get(l.ID); got.Hits != 0 || !got.LastHit.IsZero() {
		t.Fatalf("Match moved the counter: hits=%d last_hit=%v", got.Hits, got.LastHit)
	}
}

// A lure that was never hit carries Go's zero time; the dashboard renders that
// as a dash, never as "739989d ago".
func TestLureZeroLastHitIsZeroTime(t *testing.T) {
	ls := NewLureStore("")
	l, _ := ls.AddWithSub("t", "", "/plain-abc", "")
	if !ls.Get(l.ID).LastHit.IsZero() {
		t.Fatal("a fresh lure must not carry a last-hit time")
	}
	if strings.Contains(ls.Get(l.ID).LastHit.String(), "0001") == false {
		t.Fatalf("unexpected zero time %v", ls.Get(l.ID).LastHit)
	}
}
