package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func mustLocator(t *testing.T, l *Locator) *Locator {
	t.Helper()
	if err := l.Compile(); err != nil {
		t.Fatalf("compile locator: %v", err)
	}
	return l
}

func TestResolveLocatorForm(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "https://login.test.local/common/login",
		strings.NewReader("loginfmt=alice%40example.com&passwd=hunter2"))
	body := readBody(r)

	l := mustLocator(t, &Locator{Scope: "body", Format: "form", MatchKey: "passwd", MatchValue: "*"})
	if got := resolveLocator(l, r, body); got != "hunter2" {
		t.Fatalf("want hunter2, got %q", got)
	}

	l = mustLocator(t, &Locator{Scope: "body", Format: "form", MatchKey: "loginfmt"})
	if got := resolveLocator(l, r, body); got != "alice@example.com" {
		t.Fatalf("want decoded email, got %q", got)
	}
}

func TestResolveLocatorJSONPath(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "https://login.test.local/token",
		strings.NewReader(`{"auth":{"code":"ABC123"},"other":"x"}`))
	body := readBody(r)

	l := mustLocator(t, &Locator{Scope: "body", Format: "json", JSONPath: "auth.code"})
	if got := resolveLocator(l, r, body); got != "ABC123" {
		t.Fatalf("want ABC123, got %q", got)
	}
}

func TestResolveLocatorQueryAndHeaderAndCookie(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://login.test.local/cb?code=Q1&state=S1", nil)
	r.Header.Set("X-Tenant", "contoso")
	r.AddCookie(&http.Cookie{Name: "esctx", Value: "CTX"})

	q := mustLocator(t, &Locator{Scope: "url_query", MatchKey: "code"})
	if got := resolveLocator(q, r, nil); got != "Q1" {
		t.Fatalf("query: want Q1, got %q", got)
	}

	h := mustLocator(t, &Locator{Scope: "headers", MatchKey: "X-Tenant"})
	if got := resolveLocator(h, r, nil); got != "contoso" {
		t.Fatalf("header: want contoso, got %q", got)
	}

	c := mustLocator(t, &Locator{Scope: "cookies", MatchKey: "esctx"})
	if got := resolveLocator(c, r, nil); got != "CTX" {
		t.Fatalf("cookie: want CTX, got %q", got)
	}
}

func TestResolveLocatorValueFilter(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "https://login.test.local/x",
		strings.NewReader("a=1&b=2&c=3"))
	body := readBody(r)

	l := mustLocator(t, &Locator{Scope: "body", Format: "form", MatchKey: "~^[bc]$", MatchValue: "~^3$"})
	if got := resolveLocator(l, r, body); got != "3" {
		t.Fatalf("want 3, got %q", got)
	}
}

func TestLocatorRejectsBadScope(t *testing.T) {
	l := &Locator{Scope: "nonsense"}
	if err := l.Compile(); err == nil {
		t.Fatal("expected error for bad scope")
	}
}

func TestTriggerPathGlobCrossesSlash(t *testing.T) {
	tr := &Trigger{Path: "/common/telemetry/*"}
	if err := tr.Compile(); err != nil {
		t.Fatal(err)
	}
	if !tr.MatchesPath("/common/telemetry/a/b/c") {
		t.Fatal("glob should cross slashes")
	}
	if tr.MatchesPath("/common/other") {
		t.Fatal("should not match other path")
	}
}
