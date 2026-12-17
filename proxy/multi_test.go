package proxy

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// campaignBody is the smallest phishlet that builds an engine.
func campaignBody(name, domain, sub, origSub, origDomain string) string {
	return `{"name":"` + name + `","phish_domain":"` + domain + `","proxy_hosts":[{"phish_sub":"` +
		sub + `","orig_sub":"` + origSub + `","domain":"` + origDomain + `","is_landing":true}]}`
}

func mustEngine(t *testing.T, body string) *Engine {
	t.Helper()
	cm := NewConfigManager()
	if err := cm.loadFromBytes([]byte(body)); err != nil {
		t.Fatalf("load phishlet: %v", err)
	}
	e, err := NewEngine(cm, NewDataStore("", nil), NewLureStore(""))
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	return e
}

// Two campaigns on two domains both answer, and neither answers for the other.
func TestEngineSetRoutesByHost(t *testing.T) {
	o := mustEngine(t, campaignBody("o365", "o365.test.local", "login", "login", "microsoftonline.com"))
	g := mustEngine(t, campaignBody("gsuite", "gsuite.test.local", "accounts", "accounts", "accounts.google.com"))

	set, err := NewEngineSet([]*Engine{o, g})
	if err != nil {
		t.Fatalf("set: %v", err)
	}

	if got := set.Route("login.o365.test.local"); got != o {
		t.Fatalf("login.o365.test.local routed to %v", got.Name())
	}
	if got := set.Route("accounts.gsuite.test.local"); got != g {
		t.Fatalf("accounts.gsuite.test.local routed to %v", got.Name())
	}
	// A subdomain the phishlet never declared still belongs to its domain, so
	// a rewritten CDN host is served by the right campaign.
	if got := set.Route("cdn.o365.test.local:443"); got != o {
		t.Fatalf("cdn.o365.test.local routed to %v", got.Name())
	}
	if got := set.Route("login.example.com"); got != nil {
		t.Fatalf("unclaimed host routed to %v", got.Name())
	}
	if set.Len() != 2 {
		t.Fatalf("len = %d", set.Len())
	}
	domains := set.Domains()
	sort.Strings(domains)
	if len(domains) != 2 || domains[0] != "gsuite.test.local" || domains[1] != "o365.test.local" {
		t.Fatalf("domains = %v", domains)
	}
}

// One domain cannot carry two phishlets: they both want login.<domain>.
func TestEngineSetRejectsSharedDomain(t *testing.T) {
	a := mustEngine(t, campaignBody("o365", "shared.test.local", "login", "login", "microsoftonline.com"))
	b := mustEngine(t, campaignBody("gsuite", "shared.test.local", "accounts", "accounts", "accounts.google.com"))
	if _, err := NewEngineSet([]*Engine{a, b}); err == nil {
		t.Fatal("expected a collision error for a shared domain")
	}
}

// An unclaimed host is a 404, not another campaign's decoy.
func TestEngineSetUnknownHostIs404(t *testing.T) {
	o := mustEngine(t, campaignBody("o365", "o365.test.local", "login", "login", "microsoftonline.com"))
	set, err := NewEngineSet([]*Engine{o})
	if err != nil {
		t.Fatalf("set: %v", err)
	}
	rec := httptest.NewRecorder()
	set.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://nope.example.com/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d", rec.Code)
	}
}

// A lure created for one campaign must not open the gate on another.
func TestLureScopedToItsPhishlet(t *testing.T) {
	lures := NewLureStore("")
	if _, err := lures.Add("o365", "/o365-abc", ""); err != nil {
		t.Fatalf("add lure: %v", err)
	}

	o := mustEngine(t, campaignBody("o365", "o365.test.local", "login", "login", "microsoftonline.com"))
	g := mustEngine(t, campaignBody("gsuite", "gsuite.test.local", "accounts", "accounts", "accounts.google.com"))
	// Both engines share the same lure store the way they do in production.
	o.lures, g.lures = lures, lures

	r := httptest.NewRequest(http.MethodGet, "https://login.o365.test.local/o365-abc", nil)
	if ok, viaLure := o.authorized(r); !ok || !viaLure {
		t.Fatalf("o365 lure: ok=%v viaLure=%v", ok, viaLure)
	}

	// GSuite has no lures of its own, so its gate is off and everything is
	// accepted — the O365 lure path must not be what let it through.
	if g.lureGateEnabled() {
		t.Fatal("gsuite gate should be off when it has no lures of its own")
	}
	if ok, viaLure := g.authorized(r); !ok || viaLure {
		t.Fatalf("gsuite: ok=%v viaLure=%v, want ok without a lure match", ok, viaLure)
	}
	if got := lures.LenFor("gsuite"); got != 0 {
		t.Fatalf("LenFor(gsuite) = %d", got)
	}
}

// A campaign name with a path could read outside the phishlets directory.
func TestCampaignStoreRejectsPathName(t *testing.T) {
	cs := NewCampaignStore("")
	if err := cs.Put(Campaign{Phishlet: "../evil", Enabled: true}); err == nil {
		t.Fatal("expected an error for a path-bearing name")
	}
	if err := cs.Put(Campaign{Phishlet: "o365-unified", Enabled: true}); err != nil {
		t.Fatalf("bare name rejected: %v", err)
	}
	if got := cs.FilePath(&Campaign{Phishlet: "o365-unified"}); got != filepath.Join("phishlets", "o365-unified.json") {
		t.Fatalf("path = %q", got)
	}
}

// writeCampaign puts a phishlet file in dir.
func writeCampaign(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

// The manager builds one engine per enabled campaign and leaves disabled ones
// out of the routing table.
func TestManagerBuildsEveryEnabledCampaign(t *testing.T) {
	dir := t.TempDir()
	writeCampaign(t, dir, "o365", campaignBody("o365", "o365.test.local", "login", "login", "microsoftonline.com"))
	writeCampaign(t, dir, "gsuite", campaignBody("gsuite", "gsuite.test.local", "accounts", "accounts", "accounts.google.com"))
	writeCampaign(t, dir, "spare", campaignBody("spare", "spare.test.local", "www", "www", "example.com"))

	campaigns := NewCampaignStore("")
	campaigns.SetDir(dir)
	campaigns.Put(Campaign{Phishlet: "o365", Enabled: true})
	campaigns.Put(Campaign{Phishlet: "gsuite", Enabled: true})
	campaigns.Put(Campaign{Phishlet: "spare", Enabled: false})

	m := NewManager(NewDataStore("", nil), NewLureStore(""), campaigns)
	if err := m.Build(); err != nil {
		t.Fatalf("build: %v", err)
	}
	if got := m.Set().Len(); got != 2 {
		t.Fatalf("live engines = %d, want 2", got)
	}
	if m.Set().Route("www.spare.test.local") != nil {
		t.Fatal("a disabled campaign must not be routable")
	}
	if m.Set().Route("login.o365.test.local") == nil {
		t.Fatal("o365 should be routable")
	}
	if m.Set().Route("accounts.gsuite.test.local") == nil {
		t.Fatal("gsuite should be routable")
	}
}

// The domain override applies per campaign, which is what keeps two phishlets
// that both want login.<domain> apart.
func TestManagerAppliesPerCampaignDomain(t *testing.T) {
	dir := t.TempDir()
	writeCampaign(t, dir, "o365", campaignBody("o365", "o365.test.local", "login", "login", "microsoftonline.com"))
	writeCampaign(t, dir, "gsuite", campaignBody("gsuite", "gsuite.test.local", "accounts", "accounts", "accounts.google.com"))

	campaigns := NewCampaignStore("")
	campaigns.SetDir(dir)
	campaigns.Put(Campaign{Phishlet: "o365", Domain: "o365-campaign.com", Enabled: true})
	campaigns.Put(Campaign{Phishlet: "gsuite", Domain: "gsuite-campaign.com", Enabled: true})

	m := NewManager(NewDataStore("", nil), NewLureStore(""), campaigns)
	if err := m.Build(); err != nil {
		t.Fatalf("build: %v", err)
	}
	if got := m.Set().Route("login.o365-campaign.com"); got == nil || got.Name() != "o365" {
		t.Fatalf("o365 override not applied: %v", got)
	}
	if got := m.Set().Route("accounts.gsuite-campaign.com"); got == nil || got.Name() != "gsuite" {
		t.Fatalf("gsuite override not applied: %v", got)
	}
	if m.Set().Route("login.o365.test.local") != nil {
		t.Fatal("the old domain should no longer be routable")
	}
}

// Two campaigns on the same domain must be refused instead of silently
// shadowing one another.
func TestManagerRejectsCollidingDomains(t *testing.T) {
	dir := t.TempDir()
	writeCampaign(t, dir, "o365", campaignBody("o365", "o365.test.local", "login", "login", "microsoftonline.com"))
	writeCampaign(t, dir, "gsuite", campaignBody("gsuite", "gsuite.test.local", "accounts", "accounts", "accounts.google.com"))

	campaigns := NewCampaignStore("")
	campaigns.SetDir(dir)
	campaigns.Put(Campaign{Phishlet: "o365", Domain: "same.example", Enabled: true})
	campaigns.Put(Campaign{Phishlet: "gsuite", Domain: "same.example", Enabled: true})

	m := NewManager(NewDataStore("", nil), NewLureStore(""), campaigns)
	if err := m.Build(); err == nil {
		t.Fatal("expected a collision error")
	}
}

// Each phishlet posts to its own hook; a capture does not leak into the other
// campaign's webhook.
func TestWebhookSelectedPerPhishlet(t *testing.T) {
	ds := NewDataStore("", nil)
	o := NewWebhookNotifier(WebhookConfig{URL: "http://o365.example/hook"})
	g := NewWebhookNotifier(WebhookConfig{URL: "http://gsuite.example/hook"})
	ds.SetWebhooks(map[string]*WebhookNotifier{"o365": o, "gsuite": g})

	ds.mu.Lock()
	gotO := ds.webhookForLocked("o365")
	gotG := ds.webhookForLocked("gsuite")
	gotNone := ds.webhookForLocked("unknown")
	ds.mu.Unlock()

	if gotO != o {
		t.Fatal("o365 resolved the wrong notifier")
	}
	if gotG != g {
		t.Fatal("gsuite resolved the wrong notifier")
	}
	if gotNone != nil {
		t.Fatal("an unknown phishlet should fall through to the default, which is unset")
	}
}
