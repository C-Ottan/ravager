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

// A first-time document load gets the challenge page and never reaches the
// proxy, so a crawler that does not run JavaScript never sees the lure.
func TestHumanGateServesChallenge(t *testing.T) {
	e := &Engine{domain: "t.local"}
	r := httptest.NewRequest(http.MethodGet, "https://login.t.local/o365-abc", nil)
	r.Header.Set("Sec-Fetch-Dest", "document")
	rec := httptest.NewRecorder()
	if !e.handleHumanGate(rec, r) {
		t.Fatal("gate did not handle unverified document load")
	}
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Verify you are human") {
		t.Fatalf("challenge = %d %q", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "o365-abc") {
		t.Fatal("challenge leaked the lure path")
	}
}

func TestHumanGate404sUnverifiedAssets(t *testing.T) {
	e := &Engine{domain: "t.local"}
	r := httptest.NewRequest(http.MethodGet, "https://login.t.local/common/login.js", nil)
	r.Header.Set("Sec-Fetch-Dest", "script")
	rec := httptest.NewRecorder()
	if !e.handleHumanGate(rec, r) || rec.Code != http.StatusNotFound {
		t.Fatalf("asset without clearance = %d handled=%v, want 404", rec.Code, true)
	}
}

func TestHumanGatePassesWithCookie(t *testing.T) {
	e := &Engine{domain: "t.local"}
	tsReq := httptest.NewRecorder()
	tsReq.Body = nil
	// Set a cookie through the same minting path the proof endpoint uses.
	setRec := httptest.NewRecorder()
	e.setHumanCookie(setRec)
	cookies := setRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("no clearance cookie minted")
	}
	r := httptest.NewRequest(http.MethodGet, "https://login.t.local/", nil)
	r.Header.Set("Sec-Fetch-Dest", "document")
	r.AddCookie(cookies[0])
	if e.handleHumanGate(httptest.NewRecorder(), r) {
		t.Fatal("valid clearance cookie still gated")
	}
}

func TestHumanProofIssuesCookie(t *testing.T) {
	e := &Engine{domain: "t.local"}
	nonce := humanNonce()
	body, _ := json.Marshal(humanProof{
		Nonce:   nonce,
		Counter: solveHumanNonce(t, nonce),
		Browser: bgTelemetry{Webdriver: false, Plugins: 3, Langs: 2},
	})
	r := httptest.NewRequest(http.MethodPost, "https://login.t.local"+humanPath, strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	e.handleHumanGate(rec, r)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("proof = %d %q", rec.Code, rec.Body.String())
	}
	if len(rec.Result().Cookies()) == 0 || rec.Result().Cookies()[0].Name != cookieHuman {
		t.Fatal("clearance cookie not issued")
	}
}

func TestHumanProofRejectsBadCounter(t *testing.T) {
	e := &Engine{domain: "t.local"}
	nonce := humanNonce()
	good := solveHumanNonce(t, nonce)
	body, _ := json.Marshal(humanProof{
		Nonce:   nonce,
		Counter: good + 1,
		Browser: bgTelemetry{Plugins: 3, Langs: 2},
	})
	r := httptest.NewRequest(http.MethodPost, "https://login.t.local"+humanPath, strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	e.handleHumanGate(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bad counter = %d, want 403", rec.Code)
	}
}

func TestHumanProofRejectsWebdriver(t *testing.T) {
	e := &Engine{domain: "t.local"}
	nonce := humanNonce()
	body, _ := json.Marshal(humanProof{
		Nonce:   nonce,
		Counter: solveHumanNonce(t, nonce),
		Browser: bgTelemetry{Webdriver: true, Plugins: 3, Langs: 2},
	})
	r := httptest.NewRequest(http.MethodPost, "https://login.t.local"+humanPath, strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	e.handleHumanGate(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("webdriver proof = %d, want 403", rec.Code)
	}
}
