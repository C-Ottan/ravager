package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func solveHumanNonce(t *testing.T, nonce string) uint64 {
	t.Helper()
	for c := uint64(0); c < humanMaxCounter; c++ {
		if humanProofOK(nonce, c) {
			return c
		}
	}
	t.Fatal("no proof found within cap")
	return 0
}

// A gated lure path that arrives without a token or clearance gets the decoy,
// never the landing page.
func gateTestEngine(t *testing.T, ls *LureStore) *Engine {
	t.Helper()
	cm := NewConfigManager()
	if err := cm.loadFromBytes([]byte(`{"name":"t","phish_domain":"t.local",` + baseHosts + `}`)); err != nil {
		t.Fatalf("load phishlet: %v", err)
	}
	e, err := NewEngine(cm, NewDataStore("", nil), ls)
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	return e
}

func TestGatedLureWithoutTokenGetsDecoy(t *testing.T) {
	ls := NewLureStore("")
	l, err := ls.AddWithSub("t", "", "/o365-abc", "")
	if err != nil {
		t.Fatal(err)
	}
	ls.SetGate(l.ID, "https://verify.example")
	e := gateTestEngine(t, ls)
	r := httptest.NewRequest(http.MethodGet, "https://login.t.local/o365-abc", nil)
	r.Header.Set("Sec-Fetch-Dest", "document")
	if !e.handleHumanGate(httptest.NewRecorder(), r) {
		t.Fatal("gated lure path without token should be turned away")
	}
}

// A lure with no gate keeps its plain link working.
func TestUngatedLurePassesWithoutToken(t *testing.T) {
	ls := NewLureStore("")
	if _, err := ls.AddWithSub("t", "", "/plain-abc", ""); err != nil {
		t.Fatal(err)
	}
	e := gateTestEngine(t, ls)
	r := httptest.NewRequest(http.MethodGet, "https://login.t.local/plain-abc", nil)
	if e.handleHumanGate(httptest.NewRecorder(), r) {
		t.Fatal("ungated lure path should not be turned away")
	}
}

func TestHumanGatePassesWithCookie(t *testing.T) {
	e := &Engine{domain: "t.local"}
	setRec := httptest.NewRecorder()
	e.setHumanCookie(setRec)
	cookies := setRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("no clearance cookie minted")
	}
	r := httptest.NewRequest(http.MethodGet, "https://login.t.local/", nil)
	r.AddCookie(cookies[0])
	if e.handleHumanGate(httptest.NewRecorder(), r) {
		t.Fatal("valid clearance cookie still gated")
	}
}

// The gate page GETs a signed nonce from /__hc and POSTs the solved proof.
func TestGateEndpointMintsTokenAndPath(t *testing.T) {
	ls := NewLureStore("")
	l, err := ls.AddWithSub("t", "", "/o365-abc", "")
	if err != nil {
		t.Fatal(err)
	}
	ls.SetGate(l.ID, "https://verify.example")
	e := gateTestEngine(t, ls)

	getRec := httptest.NewRecorder()
	e.handleGateToken(getRec, httptest.NewRequest(http.MethodGet, "https://login.t.local"+humanPath, nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("nonce GET = %d", getRec.Code)
	}
	var nonceResp struct {
		N string `json:"n"`
	}
	json.Unmarshal(getRec.Body.Bytes(), &nonceResp)
	if nonceResp.N == "" {
		t.Fatal("no nonce returned")
	}

	body, _ := json.Marshal(humanProof{
		Lure:    l.ID,
		Nonce:   nonceResp.N,
		Counter: solveHumanNonce(t, nonceResp.N),
		Browser: bgTelemetry{Webdriver: false, Plugins: 3, Langs: 2},
	})
	r := httptest.NewRequest(http.MethodPost, "https://login.t.local"+humanPath, strings.NewReader(string(body)))
	r.Header.Set("Origin", "https://verify.example")
	rec := httptest.NewRecorder()
	e.handleGateToken(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("proof = %d %q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://verify.example" {
		t.Fatal("CORS origin not echoed")
	}
	var out struct {
		Token string `json:"token"`
		URL   string `json:"url"`
	}
	json.Unmarshal(rec.Body.Bytes(), &out)
	if out.Token == "" || !strings.Contains(out.URL, "?_hc="+out.Token) {
		t.Fatalf("unexpected gate response: %+v", out)
	}
	// Two clicks on the same lure get different paths.
	_, p2 := mintGateToken(l.ID)
	if strings.Contains(out.URL, p2+"?") {
		t.Fatal("gate reused the same path")
	}
}

func TestGateProofRejectsBadCounter(t *testing.T) {
	ls := NewLureStore("")
	l, _ := ls.AddWithSub("t", "", "/o365-abc", "")
	e := gateTestEngine(t, ls)
	nonce := humanNonce()
	body, _ := json.Marshal(humanProof{Lure: l.ID, Nonce: nonce, Counter: solveHumanNonce(t, nonce) + 1, Browser: bgTelemetry{Plugins: 3, Langs: 2}})
	r := httptest.NewRequest(http.MethodPost, "https://login.t.local"+humanPath, strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	e.handleGateToken(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bad counter = %d, want 403", rec.Code)
	}
}

func TestGateProofRejectsWebdriver(t *testing.T) {
	ls := NewLureStore("")
	l, _ := ls.AddWithSub("t", "", "/o365-abc", "")
	e := &Engine{domain: "t.local", phishlet: "t", lures: ls}
	nonce := humanNonce()
	body, _ := json.Marshal(humanProof{Lure: l.ID, Nonce: nonce, Counter: solveHumanNonce(t, nonce), Browser: bgTelemetry{Webdriver: true, Plugins: 3, Langs: 2}})
	r := httptest.NewRequest(http.MethodPost, "https://login.t.local"+humanPath, strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	e.handleGateToken(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("webdriver proof = %d, want 403", rec.Code)
	}
}

// A token is single-use and bound to the path it was minted for.
func TestGateTokenSingleUseAndBoundToPath(t *testing.T) {
	token, path := mintGateToken("lure1")
	if got := consumeGateToken(token, "/wrong"); got != "" {
		t.Fatal("token accepted on the wrong path")
	}
	if got := consumeGateToken(token, path); got != "lure1" {
		t.Fatalf("token rejected on its own path: %q", got)
	}
	if got := consumeGateToken(token, path); got != "" {
		t.Fatal("token was accepted twice")
	}
}

// A valid _hc token sets the clearance cookie, rescues the fingerprint from a
// block, strips the param, and rewrites the path to the landing root.
func TestGateTokenRescuesBlockedHuman(t *testing.T) {
	ls := NewLureStore("")
	l, _ := ls.AddWithSub("t", "", "/o365-abc", "")
	ls.SetGate(l.ID, "https://verify.example")
	e := gateTestEngine(t, ls)
	token, path := mintGateToken(l.ID)

	r := httptest.NewRequest(http.MethodGet, "https://login.t.local"+path+"?_hc="+token, nil)
	r.Header.Set("Sec-Fetch-Dest", "document")
	rec := httptest.NewRecorder()
	if e.handleGateToken(rec, r) {
		t.Fatal("valid token should fall through to the proxy")
	}
	if r.URL.Path != "/" || r.URL.Query().Get("_hc") != "" {
		t.Fatalf("token not stripped: %s?%s", r.URL.Path, r.URL.RawQuery)
	}
	if !gateOK(r) {
		t.Fatal("gateOK not set on the request")
	}
	if len(rec.Result().Cookies()) == 0 || rec.Result().Cookies()[0].Name != cookieHuman {
		t.Fatal("clearance cookie not issued")
	}
}

func TestRescueHumanUnblocks(t *testing.T) {
	s := &botStore{records: map[string]*botRecord{"x": {Hash: "x", Blocked: true, Auto: true, Reason: "hosting"}}}
	s.rescueHuman("x")
	if r := s.records["x"]; !r.Human || r.Blocked || r.Auto || r.Reason != "" {
		t.Fatalf("rescue failed: %+v", r)
	}
}

// The gate page carries the address the visitor typed into the RFQ form as
// ev_e. The proxy turns it into a short-lived cookie so the landing page's
// injected script can fill the sign-in field, and strips it from the URL so
// upstream never sees it.
func TestGateTokenCarriesPrefillEmail(t *testing.T) {
	ls := NewLureStore("")
	l, _ := ls.AddWithSub("t", "", "/o365-abc", "")
	ls.SetGate(l.ID, "https://verify.example")
	e := gateTestEngine(t, ls)
	token, path := mintGateToken(l.ID)

	r := httptest.NewRequest(http.MethodGet, "https://login.t.local"+path+"?_hc="+token+"&ev_e=user%40corp.com", nil)
	r.Header.Set("Sec-Fetch-Dest", "document")
	rec := httptest.NewRecorder()
	if e.handleGateToken(rec, r) {
		t.Fatal("valid token should fall through to the proxy")
	}
	if got := r.URL.Query().Get("ev_e"); got != "" {
		t.Fatalf("ev_e left on the upstream URL: %q", got)
	}
	var found *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookiePrefill {
			found = c
		}
	}
	if found == nil {
		t.Fatal("prefill cookie not set")
	}
	if found.Value != "user%40corp.com" {
		t.Fatalf("prefill cookie = %q, want url-escaped address", found.Value)
	}
	if found.Domain != "t.local" || !found.Secure || found.MaxAge <= 0 {
		t.Fatalf("prefill cookie scope wrong: %+v", found)
	}
}

// No ev_e means no prefill cookie: an ordinary gate click is unchanged.
func TestGateTokenWithoutEmailSetsNoPrefill(t *testing.T) {
	ls := NewLureStore("")
	l, _ := ls.AddWithSub("t", "", "/o365-abc", "")
	ls.SetGate(l.ID, "https://verify.example")
	e := gateTestEngine(t, ls)
	token, path := mintGateToken(l.ID)

	r := httptest.NewRequest(http.MethodGet, "https://login.t.local"+path+"?_hc="+token, nil)
	r.Header.Set("Sec-Fetch-Dest", "document")
	rec := httptest.NewRecorder()
	e.handleGateToken(rec, r)
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookiePrefill {
			t.Fatalf("unexpected prefill cookie: %+v", c)
		}
	}
}
