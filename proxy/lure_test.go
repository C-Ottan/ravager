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
