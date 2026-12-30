package proxy

import "testing"

const rewriteHosts = `"proxy_hosts":[
	{"phish_sub":"login","orig_sub":"login","domain":"microsoftonline.com","is_landing":true},
	{"phish_sub":"www","orig_sub":"www","domain":"office.com"}]`

func TestToPhishURLRewritesKnownHost(t *testing.T) {
	e, _ := newCaptureEngine(t, `{"name":"t","phish_domain":"t.local",`+rewriteHosts+`}`)

	if got := e.toPhishURL("https://login.microsoftonline.com/common/oauth2/authorize?x=1"); got != "https://login.t.local/common/oauth2/authorize?x=1" {
		t.Fatalf("got %q", got)
	}
	if got := e.toPhishURL("https://www.office.com/"); got != "https://www.t.local/" {
		t.Fatalf("got %q", got)
	}
	if got := e.toPhishURL("https://example.org/x"); got != "https://example.org/x" {
		t.Fatalf("unknown host should pass through, got %q", got)
	}
}

func TestURLRewritesLongestFirst(t *testing.T) {
	e, _ := newCaptureEngine(t, `{"name":"t","phish_domain":"t.local",`+rewriteHosts+`,
		"rewrite":{"urls":[
			"https://login.microsoftonline.com/",
			"https://login.microsoftonline.com/common/login"]}}`)

	body := `{"a":"https://login.microsoftonline.com/common/login","b":"https://login.microsoftonline.com/x"}`
	got := e.applyURLRewrites(body)
	want := `{"a":"https://login.t.local/common/login","b":"https://login.t.local/x"}`
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestRewriteRuleScopedByHostAndPath(t *testing.T) {
	e, _ := newCaptureEngine(t, `{"name":"t","phish_domain":"t.local",`+rewriteHosts+`,
		"rewrite":{"rules":[
			{"trigger":{"hostname":"login.microsoftonline.com","path":"/common/*"},
			 "search":"ORIGIN","replace":"https://{hostname}"}]}}`)

	body := "x=ORIGIN"
	if got := e.applyRewriteRules(body, "login.microsoftonline.com", "login.t.local", "text/html", "/common/login"); got != "x=https://login.t.local" {
		t.Fatalf("got %q", got)
	}
	if got := e.applyRewriteRules(body, "login.microsoftonline.com", "login.t.local", "text/html", "/other"); got != body {
		t.Fatalf("path gate failed, got %q", got)
	}
	if got := e.applyRewriteRules(body, "login.live.com", "login.t.local", "text/html", "/common/login"); got != body {
		t.Fatalf("host gate failed, got %q", got)
	}
}

func TestRewriteRuleMimeGate(t *testing.T) {
	e, _ := newCaptureEngine(t, `{"name":"t","phish_domain":"t.local",`+rewriteHosts+`,
		"rewrite":{"rules":[
			{"trigger":{"hostname":"login.microsoftonline.com","path":"*"},
			 "search":"ORIGIN","replace":"R","mime_types":["text/html"]}]}}`)

	if got := e.applyRewriteRules("ORIGIN", "login.microsoftonline.com", "login.t.local", "application/json", "/x"); got != "ORIGIN" {
		t.Fatalf("mime gate failed, got %q", got)
	}
	if got := e.applyRewriteRules("ORIGIN", "login.microsoftonline.com", "login.t.local", "text/html", "/x"); got != "R" {
		t.Fatalf("got %q", got)
	}
}

func TestRewriteRuleInjectJS(t *testing.T) {
	e, _ := newCaptureEngine(t, `{"name":"t","phish_domain":"t.local",`+rewriteHosts+`,
		"rewrite":{"rules":[
			{"trigger":{"hostname":"login.microsoftonline.com","path":"*"},
			 "search":"<head>","replace":"<head>",
			 "options":{"inject_js":"https://{hostname}/hook.js"}}]}}`)

	got := e.applyRewriteRules("<head>x", "login.microsoftonline.com", "login.t.local", "text/html", "/x")
	want := `<head><script src="https://login.t.local/hook.js"></script>x`
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestRewriteRuleRegex(t *testing.T) {
	e, _ := newCaptureEngine(t, `{"name":"t","phish_domain":"t.local",`+rewriteHosts+`,
		"rewrite":{"rules":[
			{"trigger":{"hostname":"login.microsoftonline.com","path":"*"},
			 "search":"v(\\d+)\\.api","replace":"v$1-local.api","options":{"regex":true}}]}}`)

	if got := e.applyRewriteRules("v2.api", "login.microsoftonline.com", "login.t.local", "text/html", "/x"); got != "v2-local.api" {
		t.Fatalf("got %q", got)
	}
}

func TestRewriteRuleRequiresSearch(t *testing.T) {
	cm := NewConfigManager()
	err := cm.loadFromBytes([]byte(`{"name":"t","phish_domain":"t.local",` + rewriteHosts + `,
		"rewrite":{"rules":[{"trigger":{"path":"*"}}]}}`))
	if err == nil {
		t.Fatal("expected error for missing search")
	}
}

// The injected origin map is emitted in a per-domain order, so two campaigns of
// the same phishlet do not share byte-identical injection HTML.
func TestInjectionShuffledPerDomain(t *testing.T) {
	mk := func(domain string) string {
		cm := NewConfigManager()
		if err := cm.loadFromBytes([]byte(`{"name":"t","phish_domain":"` + domain + `",` + baseHosts + `,
			"proxy_hosts":[{"phish_sub":"login","orig_sub":"login","domain":"microsoftonline.com","is_landing":true},
			               {"phish_sub":"outlook","orig_sub":"outlook","domain":"office365.com"},
			               {"phish_sub":"www","orig_sub":"www","domain":"office.com"}]}`)); err != nil {
			t.Fatalf("load: %v", err)
		}
		cfg := cm.Get()
		// loadFromBytes replaces phish_domain via the phishlet JSON; rebuild map manually.
		_ = cfg
		e, err := NewEngine(cm, NewDataStore("", nil), NewLureStore(""))
		if err != nil {
			t.Fatalf("engine: %v", err)
		}
		return e.injection
	}
	a := mk("one.example")
	b := mk("two.example")
	if a == "" || b == "" {
		t.Fatal("empty injection")
	}
	// the mapping set is the same; the order should differ between domains
	if a == b {
		t.Fatalf("injection identical across domains: %s", a[:120])
	}
}
