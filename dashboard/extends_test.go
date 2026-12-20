package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ravager/proxy"
)

// Duplicating a phishlet for a second domain writes a thin copy that points at
// the template, so an edit to the template reaches the new domain too.
func TestDuplicateWritesExtendsLink(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.MkdirAll("phishlets", 0o755); err != nil {
		t.Fatal(err)
	}
	src := `{"name":"o365-unified","phish_domain":"a.site",
		"proxy_hosts":[{"phish_sub":"login","orig_sub":"login","domain":"microsoftonline.com","is_landing":true}],
		"rewrite":{"rules":[{"trigger":{"hostname":"login.microsoftonline.com","path":"*"},"search":"</body>","options":{"inject_html":"<script>window.__evPk=1;</script>"}}]}}`
	os.WriteFile(filepath.Join("phishlets", "o365-unified.json"), []byte(src), 0o644)

	camps := proxy.NewCampaignStore(filepath.Join(dir, "data", "campaigns.json"))
	if err := camps.Put(proxy.Campaign{Phishlet: "o365-unified", Domain: "a.site", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t)
	s.mgr = proxy.NewManager(s.store, proxy.NewLureStore(""), camps)

	req := httptest.NewRequest(http.MethodPost, "/api/phishlets/o365-unified/duplicate", strings.NewReader(`{"name":"o365-unified-2","domain":"b.site"}`))
	req.SetPathValue("name", "o365-unified")
	rec := httptest.NewRecorder()
	s.handlePhishletDuplicate(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}

	raw, err := os.ReadFile(filepath.Join("phishlets", "o365-unified-2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if out["extends"] != "o365-unified" {
		t.Fatalf("extends = %v, want o365-unified", out["extends"])
	}
	if out["name"] != "o365-unified-2" || out["phish_domain"] != "b.site" {
		t.Fatalf("identity wrong: name=%v domain=%v", out["name"], out["phish_domain"])
	}
	// The copy is live on the new domain and the template is untouched.
	set := s.mgr.Set()
	if set == nil || set.Route("login.b.site") == nil {
		t.Fatal("copy not routed on its domain")
	}
	if set.Route("login.a.site") == nil {
		t.Fatal("template stopped routing")
	}
}

// The template is repo-owned: an edit to it reaches the copy without the copy
// file being touched. This is the whole point of the link.
func TestTemplateEditReachesDuplicatedDomain(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.MkdirAll("phishlets", 0o755); err != nil {
		t.Fatal(err)
	}
	src := `{"name":"o365-unified","phish_domain":"a.site",
		"proxy_hosts":[{"phish_sub":"login","orig_sub":"login","domain":"microsoftonline.com","is_landing":true}],
		"rewrite":{"rules":[{"trigger":{"hostname":"login.microsoftonline.com","path":"*"},"search":"</body>","options":{"inject_html":"<script>window.__evPk=1;</script>"}}]}}`
	os.WriteFile(filepath.Join("phishlets", "o365-unified.json"), []byte(src), 0o644)

	camps := proxy.NewCampaignStore(filepath.Join(dir, "data", "campaigns.json"))
	s := newTestServer(t)
	s.mgr = proxy.NewManager(s.store, proxy.NewLureStore(""), camps)

	req := httptest.NewRequest(http.MethodPost, "/api/phishlets/o365-unified/duplicate", strings.NewReader(`{"name":"o365-unified-2","domain":"b.site"}`))
	req.SetPathValue("name", "o365-unified")
	s.handlePhishletDuplicate(httptest.NewRecorder(), req)

	// The template gains a rule (as a git pull would).
	updated := strings.Replace(src, `"rules":[`,
		`"rules":[
    {"trigger":{"hostname":"login.microsoftonline.com","path":"*GetCredentialType*"},"search":"\"HasFido\":1","options":{"regex":true,"inject_html":"<script>window.__evPk2=1;</script>"}},`, 1)
	os.WriteFile(filepath.Join("phishlets", "o365-unified.json"), []byte(updated), 0o644)

	if err := s.mgr.Reload(); err != nil {
		t.Fatal(err)
	}
	e := s.mgr.Set().Route("login.b.site")
	if e == nil {
		t.Fatal("copy not routed after reload")
	}
	p := s.mgr.Phishlet("o365-unified-2")
	if p == nil {
		t.Fatal("copy not loaded")
	}
	if n := len(p.Rewrite.Rules); n != 2 {
		t.Fatalf("copy rules = %d, want 2 after the template edit", n)
	}
}
