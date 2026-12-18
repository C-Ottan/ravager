package dashboard

import (
	"strings"
	"testing"
)

// The gate link carries the lure id and the phish host, so one hosted gate
// page works for every campaign: adding a new domain never needs an edit to
// the gate HTML.
func TestGateLinkCarriesHost(t *testing.T) {
	got := gateLink("https://gate.example/", "abc123", "login.newdomain.site")
	if got != "https://gate.example/?l=abc123&h=login.newdomain.site" {
		t.Fatalf("gate link = %q", got)
	}
	if got := gateLink("https://gate.example/?x=1", "abc123", "login.d.site"); !strings.Contains(got, "&l=abc123&h=login.d.site") {
		t.Fatalf("query-bearing gate link = %q", got)
	}
	if got := gateLink("https://gate.example/", "abc123", ""); got != "https://gate.example/?l=abc123" {
		t.Fatalf("hostless gate link = %q", got)
	}
	if got := gateLink("  ", "abc123", "login.d.site"); got != "" {
		t.Fatalf("empty gate = %q, want empty", got)
	}
}
