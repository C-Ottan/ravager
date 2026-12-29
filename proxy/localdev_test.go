package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A lab box serves every phish host from a private address, where the
// browser, the dashboard's domain probe and any script share one IP. The
// operator's own browser must never be auto-blocked there; production victims
// arrive from public addresses and are judged as before.
func TestLocalIPNeverAutoBlocked(t *testing.T) {
	s := &botStore{records: map[string]*botRecord{}}
	for i := 0; i < autoPathLimit+4; i++ {
		s.observe("lab", "192.168.0.171", "Mozilla/5.0 Chrome/159", "", false)
		s.recordPath("lab", "/p"+string(rune('a'+i)))
	}
	if r := s.records["lab"]; r.Blocked {
		t.Fatalf("local fingerprint was auto-blocked: %+v", r)
	}
	// A bot UA on a local address still blocks: the exemption is only for the
	// behavioural rules, not for an announced crawler.
	s.observe("labbot", "192.168.0.171", "curl/8.4.0", "user-agent", true)
	if r := s.records["labbot"]; !r.Blocked {
		t.Fatalf("bot UA on local address should block: %+v", r)
	}
	// Loopback and IPv6 loopback are exempt too.
	for _, ip := range []string{"127.0.0.1", "::1", "10.1.2.3", "172.16.5.5"} {
		s.observe("x"+ip, ip, "Mozilla/5.0 Chrome/159", "", false)
		for i := 0; i < autoPathLimit+2; i++ {
			s.recordPath("x"+ip, "/q"+string(rune('a'+i)))
		}
		if s.records["x"+ip].Blocked {
			t.Fatalf("%s was auto-blocked", ip)
		}
	}
}

// One sign-in page pulls a dozen assets. Those must not count as distinct
// paths or a real browser crosses the many-paths limit mid-sign-in.
func TestAssetPathsDoNotTripManyPaths(t *testing.T) {
	s := &botStore{records: map[string]*botRecord{}}
	s.observe("fp", "1.2.3.4", "Mozilla/5.0 Chrome/159", "", false)
	assets := []string{
		"/shared/1.0/content/js/ConvergedLogin_PCore_eH01.js",
		"/ests/2.1/content/cdnbundles/converged.v2.login.min.css",
		"/shared/1.0/content/images/microsoft_logo.svg",
		"/shared/1.0/content/images/favicon.ico",
		"/favicon.ico",
	}
	for _, a := range assets {
		s.recordPath("fp", a)
	}
	if r := s.records["fp"]; r.Blocked {
		t.Fatalf("assets tripped many-paths: %+v", r)
	}
	if len(s.records["fp"].Paths) != 0 {
		t.Fatalf("asset paths were recorded: %v", s.records["fp"].Paths)
	}
	// Page paths still count.
	for i := 0; i < autoPathLimit; i++ {
		s.recordPath("fp", "/page"+string(rune('a'+i)))
	}
	if r := s.records["fp"]; !r.Blocked || r.Reason != "many-paths" {
		t.Fatalf("page paths did not trip many-paths: %+v", r)
	}
}

// The decoy answers at its own root and for asset-looking paths; any other
// page path is a real 404 so a scanner sees a normal site's missing pages
// instead of a copy of the decoy under every guessed URL.
func TestSpoofRedirectsToDecoyPath(t *testing.T) {
	cm := NewConfigManager()
	if err := cm.loadFromBytes([]byte(`{"name":"t","phish_domain":"t.local",` + baseHosts + `,
		"unauth_url":"https://www.bbc.com/news"}`)); err != nil {
		t.Fatalf("load phishlet: %v", err)
	}
	e, err := NewEngine(cm, NewDataStore("", nil), NewLureStore(""))
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	// A guessed page path is a 404, not the decoy.
	r := httptest.NewRequest(http.MethodGet, "https://login.t.local/logingfggfdfd", nil)
	r.Header.Set("Sec-Fetch-Dest", "document")
	w := httptest.NewRecorder()
	e.serveSpoof(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}

	// The root is sent to the decoy's base path on the phish host.
	root := httptest.NewRequest(http.MethodGet, "https://login.t.local/", nil)
	root.Header.Set("Sec-Fetch-Dest", "document")
	wr := httptest.NewRecorder()
	e.serveSpoof(wr, root)
	if wr.Code != http.StatusMovedPermanently {
		t.Fatalf("root status = %d, want 301", wr.Code)
	}
	if loc := wr.Header().Get("Location"); loc != "https://login.t.local/news" {
		t.Fatalf("Location = %q", loc)
	}

	// Already on the decoy path: no redirect loop, the proxy serves it.
	r2 := httptest.NewRequest(http.MethodGet, "https://login.t.local/news", nil)
	r2.Header.Set("Sec-Fetch-Dest", "document")
	w2 := httptest.NewRecorder()
	e.serveSpoof(w2, r2)
	if w2.Code == http.StatusMovedPermanently || w2.Code == http.StatusFound {
		t.Fatalf("redirect loop on decoy path: %q", w2.Header().Get("Location"))
	}
}
