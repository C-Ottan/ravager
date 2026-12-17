package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A victim who already holds the clearance cookie still hits the lure URL from
// their history. The lure path only exists on the phish host, so it has to keep
// being rewritten to the landing root; otherwise upstream answers 404.
func TestLurePathWinsOverClearanceCookie(t *testing.T) {
	cm := NewConfigManager()
	if err := cm.loadFromBytes([]byte(`{"name":"t","phish_domain":"t.local",` + baseHosts + `,
		"lures":["/o365-9f3a2c"]}`)); err != nil {
		t.Fatalf("load phishlet: %v", err)
	}
	e, err := NewEngine(cm, NewDataStore("", nil), NewLureStore(""))
	if err != nil {
		t.Fatalf("engine: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "https://login.t.local/o365-9f3a2c", nil)
	r.AddCookie(&http.Cookie{Name: cookieClear, Value: "1"})

	ok, viaLure := e.authorized(r)
	if !ok {
		t.Fatal("authorized = false, want true")
	}
	if !viaLure {
		t.Fatal("viaLure = false, want true so the path is rewritten to the root")
	}
}

// The cookie alone still grants access for every other path.
func TestClearanceCookieGrantsAccess(t *testing.T) {
	cm := NewConfigManager()
	if err := cm.loadFromBytes([]byte(`{"name":"t","phish_domain":"t.local",` + baseHosts + `,
		"lures":["/o365-9f3a2c"]}`)); err != nil {
		t.Fatalf("load phishlet: %v", err)
	}
	e, err := NewEngine(cm, NewDataStore("", nil), NewLureStore(""))
	if err != nil {
		t.Fatalf("engine: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "https://login.t.local/common/oauth2/v2.0/authorize", nil)
	r.AddCookie(&http.Cookie{Name: cookieClear, Value: "1"})

	ok, viaLure := e.authorized(r)
	if !ok {
		t.Fatal("authorized = false, want true")
	}
	if viaLure {
		t.Fatal("viaLure = true, want false so the real path is preserved")
	}
}

// No cookie, no lure path: the decoy gets the request.
func TestUnauthorizedWithoutLureOrCookie(t *testing.T) {
	cm := NewConfigManager()
	if err := cm.loadFromBytes([]byte(`{"name":"t","phish_domain":"t.local",` + baseHosts + `,
		"lures":["/o365-9f3a2c"]}`)); err != nil {
		t.Fatalf("load phishlet: %v", err)
	}
	e, err := NewEngine(cm, NewDataStore("", nil), NewLureStore(""))
	if err != nil {
		t.Fatalf("engine: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "https://login.t.local/common/oauth2/v2.0/authorize", nil)

	if ok, _ := e.authorized(r); ok {
		t.Fatal("authorized = true, want false")
	}
}

// AddBatch gives every link its own path, so two recipients never share a URL
// and a single reported path cannot burn the whole batch.
func TestAddBatchUniquePaths(t *testing.T) {
	ls := NewLureStore("")
	made, err := ls.AddBatch("o365", "login", "wave 1", 300)
	if err != nil {
		t.Fatalf("AddBatch: %v", err)
	}
	if len(made) != 300 {
		t.Fatalf("got %d lures, want 300", len(made))
	}
	seen := map[string]bool{}
	for _, l := range made {
		if seen[l.Path] {
			t.Fatalf("duplicate path %q", l.Path)
		}
		seen[l.Path] = true
		if l.Sub != "login" || l.Note != "wave 1" {
			t.Fatalf("unexpected lure fields: %+v", l)
		}
		if !l.Active(l.Created) {
			t.Fatalf("new lure is paused: %+v", l)
		}
	}
	if ls.LenFor("o365") != 300 {
		t.Fatalf("LenFor = %d, want 300", ls.LenFor("o365"))
	}
}

func TestAddBatchRejectsBadCountAndSub(t *testing.T) {
	ls := NewLureStore("")
	if _, err := ls.AddBatch("o365", "", "", 0); err == nil {
		t.Fatal("count 0 accepted")
	}
	if _, err := ls.AddBatch("o365", "", "", 1001); err == nil {
		t.Fatal("count 1001 accepted")
	}
	if _, err := ls.AddBatch("o365", "bad sub", "", 1); err == nil {
		t.Fatal("invalid subdomain accepted")
	}
}
