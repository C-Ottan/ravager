package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

const exitHosts = `"proxy_hosts":[
	{"phish_sub":"login","orig_sub":"login","domain":"microsoftonline.com","is_landing":true},
	{"phish_sub":"www","orig_sub":"www","domain":"office.com"}
]`

// The configured landing page is normally a real Microsoft host that is also
// a proxy host (www.office.com). The exit redirect must still fire for it,
// otherwise the victim stays inside the proxied app and, for an unlicensed
// work tenant, m365.cloud.microsoft bounces them to copilot's "Chat isn't
// available" page.
func TestAfterAuthExitRedirectsToProxiedLandingPage(t *testing.T) {
	e, store := newCaptureEngine(t, `{"name":"t","phish_domain":"t.local",`+exitHosts+`,
		"redirect_url":"https://www.office.com/"}`)

	store.UpsertCredential("v1", "a@b.test", "pw", nil, "1.2.3.4", "ua", "/", "t")
	store.MarkComplete(store.victimByID("v1"))

	r := httptest.NewRequest(http.MethodGet, "https://www.t.local/", nil)
	r.Host = "www.t.local"
	r.Header.Set("Sec-Fetch-Dest", "document")
	w := httptest.NewRecorder()

	if !e.afterAuthExit(w, r, e.config.Get(), "v1") {
		t.Fatal("exit redirect did not fire for a proxied landing page")
	}
	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "https://www.office.com/" {
		t.Fatalf("Location = %q", loc)
	}
}

// A redirect_url that points at a phish host would send the victim straight
// back through the proxy, so that one is still skipped.
func TestAfterAuthExitSkipsPhishHostTarget(t *testing.T) {
	e, store := newCaptureEngine(t, `{"name":"t","phish_domain":"t.local",`+exitHosts+`,
		"redirect_url":"https://login.t.local/"}`)

	store.UpsertCredential("v1", "a@b.test", "pw", nil, "1.2.3.4", "ua", "/", "t")
	store.MarkComplete(store.victimByID("v1"))

	r := httptest.NewRequest(http.MethodGet, "https://www.t.local/", nil)
	r.Host = "www.t.local"
	r.Header.Set("Sec-Fetch-Dest", "document")
	w := httptest.NewRecorder()

	if e.afterAuthExit(w, r, e.config.Get(), "v1") {
		t.Fatalf("exit fired for a phish-host target, Location = %q", w.Header().Get("Location"))
	}
}

// Any external page is a valid landing page: a download, a document, a
// "session expired" page.
func TestAfterAuthExitAllowsAnyExternalPage(t *testing.T) {
	e, store := newCaptureEngine(t, `{"name":"t","phish_domain":"t.local",`+exitHosts+`,
		"redirect_url":"https://files.example.net/report.pdf"}`)

	store.UpsertCredential("v1", "a@b.test", "pw", nil, "1.2.3.4", "ua", "/", "t")
	store.MarkComplete(store.victimByID("v1"))

	r := httptest.NewRequest(http.MethodGet, "https://www.t.local/", nil)
	r.Host = "www.t.local"
	r.Header.Set("Sec-Fetch-Dest", "document")
	w := httptest.NewRecorder()

	if !e.afterAuthExit(w, r, e.config.Get(), "v1") {
		t.Fatal("exit redirect did not fire for an external landing page")
	}
	if loc := w.Header().Get("Location"); loc != "https://files.example.net/report.pdf" {
		t.Fatalf("Location = %q", loc)
	}
}
