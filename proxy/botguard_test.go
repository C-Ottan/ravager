package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLooksLikeBotUA(t *testing.T) {
	bots := []string{
		"curl/8.4.0",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 HeadlessChrome/120.0",
		"python-requests/2.31.0",
		"Go-http-client/1.1",
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
		"",
		"Mozilla/5.0 (compatible; NetcraftSurveyAgent/1.0; +netcraft.com)",
		"NetcraftBot/1.0",
		"Mozilla/5.0 (compatible; urlscan.io; +https://urlscan.io)",
		"VirusTotal",
		"CensysInspect/1.1",
		"Shodan",
		"Proofpoint",
		"Mimecast",
		"Barracuda",
		"Zscaler",
		"Symantec",
		"Forcepoint",
		"RecordedFuture",
		"Expanse",
		"nssurvey",
	}
	for _, ua := range bots {
		if !looksLikeBotUA(ua) {
			t.Errorf("expected bot UA %q to be blocked", ua)
		}
	}
	real := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
	if looksLikeBotUA(real) {
		t.Errorf("real browser UA %q was flagged", real)
	}
}

func TestTelemetryIsBot(t *testing.T) {
	if !telemetryIsBot(bgTelemetry{Webdriver: true, Plugins: 3, Langs: 2}) {
		t.Error("webdriver=true should be a bot")
	}
	if !telemetryIsBot(bgTelemetry{Plugins: 0, Langs: 0}) {
		t.Error("no plugins and no languages should be a bot")
	}
	if telemetryIsBot(bgTelemetry{Plugins: 3, Langs: 2}) {
		t.Error("normal telemetry should pass")
	}
}

func TestBotGuardChallengeEndpoint(t *testing.T) {
	e, _ := newCaptureEngine(t, `{"name":"t","phish_domain":"t.local",`+baseHosts+`}`)

	req := httptest.NewRequest(http.MethodPost, "https://login.t.local"+bgPath, strings.NewReader(`{"w":false,"p":3,"l":2}`))
	w := httptest.NewRecorder()
	if !e.handleBotGuard(w, req) {
		t.Fatal("challenge endpoint did not handle the request")
	}
	if w.Code != http.StatusNoContent {
		t.Fatalf("got %d want 204", w.Code)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != cookieBG || cookies[0].Value != "1" {
		t.Fatalf("expected clearance cookie, got %+v", cookies)
	}

	req2 := httptest.NewRequest(http.MethodPost, "https://login.t.local"+bgPath, strings.NewReader(`{"w":true,"p":0,"l":0}`))
	w2 := httptest.NewRecorder()
	e.handleBotGuard(w2, req2)
	c2 := w2.Result().Cookies()
	if len(c2) != 1 || c2[0].Value != "0" {
		t.Fatalf("expected bot cookie 0, got %+v", c2)
	}
}

func TestBotBlockedByUA(t *testing.T) {
	e, _ := newCaptureEngine(t, `{"name":"t","phish_domain":"t.local",`+baseHosts+`}`)
	req := httptest.NewRequest(http.MethodGet, "https://login.t.local/", nil)
	req.Header.Set("User-Agent", "curl/8.4.0")
	if !e.botBlocked(req) {
		t.Fatal("curl should be blocked")
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36")
	if e.botBlocked(req) {
		t.Fatal("real browser should not be blocked")
	}
}
