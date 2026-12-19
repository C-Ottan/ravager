package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// An unmapped subdomain of a mapped host must forward to the same subdomain
// upstream. Microsoft's MSA privacy notice lives at
// privacynotice.account.microsoft.com; the auto-pair rewrite turns that into
// privacynotice.account.<phish-domain>, which is not a proxy_hosts entry. It
// used to fall back to the landing host and 404 on /notice.
func TestUnmappedSubdomainForwardsToSameSubdomainUpstream(t *testing.T) {
	e := mustEngine(t, `{"name":"t","phish_domain":"t.local","proxy_hosts":[
		{"phish_sub":"login","orig_sub":"login","domain":"microsoftonline.com","is_landing":true},
		{"phish_sub":"account","orig_sub":"account","domain":"microsoft.com"}]}`)

	r := httptest.NewRequest(http.MethodGet, "https://privacynotice.account.t.local/notice?ru=x", nil)
	e.director(r)
	if got := r.URL.Host; got != "privacynotice.account.microsoft.com" {
		t.Fatalf("upstream host = %q, want privacynotice.account.microsoft.com", got)
	}
	if got := r.Host; got != "privacynotice.account.microsoft.com" {
		t.Fatalf("Host header = %q, want privacynotice.account.microsoft.com", got)
	}
	if got := r.URL.Path; got != "/notice" {
		t.Fatalf("path = %q, want /notice", got)
	}
}

// A host with no mapped suffix still falls back to the landing host.
func TestUnrelatedHostStillFallsBackToLanding(t *testing.T) {
	e := mustEngine(t, `{"name":"t","phish_domain":"t.local","proxy_hosts":[
		{"phish_sub":"login","orig_sub":"login","domain":"microsoftonline.com","is_landing":true},
		{"phish_sub":"account","orig_sub":"account","domain":"microsoft.com"}]}`)

	r := httptest.NewRequest(http.MethodGet, "https://random.t.local/", nil)
	e.director(r)
	if got := r.URL.Host; got != "login.microsoftonline.com" {
		t.Fatalf("upstream host = %q, want login.microsoftonline.com", got)
	}
}
