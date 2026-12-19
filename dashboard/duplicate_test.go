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

// A campaign is one phishlet file plus one domain, so a second domain needs a
// second phishlet file. Duplicating must copy every behaviour and change only
// the identity: name and phish_domain.
func TestDuplicatePhishletBindsNewDomain(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.MkdirAll("phishlets", 0o755); err != nil {
		t.Fatal(err)
	}
	src := `{
  "name": "o365-unified",
  "phish_domain": "old.site",
  "proxy_hosts": [
    {"phish_sub": "login", "orig_sub": "login", "domain": "microsoftonline.com", "is_landing": true},
    {"phish_sub": "loginlive", "orig_sub": "login", "domain": "live.com"}
  ],
  "auth_tokens": [{"domain": "login.live.com", "keys": ["MSPAuth:opt"]}],
  "credentials": {"username": {"key": "username", "aliases": ["loginfmt"], "search": "(.*)", "type": "post"}}
}`
	if err := os.WriteFile(filepath.Join("phishlets", "o365-unified.json"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	camps := proxy.NewCampaignStore(filepath.Join(dir, "data", "campaigns.json"))
	if err := camps.Put(proxy.Campaign{Phishlet: "o365-unified", Domain: "old.site", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t)
	s.mgr = proxy.NewManager(s.store, proxy.NewLureStore(""), camps)

	body := strings.NewReader(`{"name":"o365-unified-2","domain":"new.site"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/phishlets/o365-unified/duplicate", body)
	req.SetPathValue("name", "o365-unified")
	rec := httptest.NewRecorder()
	s.handlePhishletDuplicate(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}

	// The original keeps its domain.
	if c, ok := camps.Get("o365-unified"); !ok || c.Domain != "old.site" {
		t.Fatalf("original campaign changed: %+v", c)
	}
	// The copy is registered and bound to the new domain.
	c, ok := camps.Get("o365-unified-2")
	if !ok {
		t.Fatal("copy not registered")
	}
	if c.Domain != "new.site" || !c.Enabled {
		t.Fatalf("copy campaign = %+v, want domain new.site enabled", c)
	}

	raw, err := os.ReadFile(filepath.Join("phishlets", "o365-unified-2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if out["name"] != "o365-unified-2" || out["phish_domain"] != "new.site" {
		t.Fatalf("identity not rewritten: name=%v phish_domain=%v", out["name"], out["phish_domain"])
	}
	hosts, _ := out["proxy_hosts"].([]any)
	if len(hosts) != 2 {
		t.Fatalf("proxy_hosts lost: %v", out["proxy_hosts"])
	}
	if _, ok := out["auth_tokens"]; !ok {
		t.Fatal("auth_tokens lost in the copy")
	}
	if _, ok := out["credentials"]; !ok {
		t.Fatal("credentials lost in the copy")
	}

	// Both domains are live at once.
	set := s.mgr.Set()
	if set == nil {
		t.Fatal("no engine set after duplicate")
	}
	if e := set.Route("login.new.site"); e == nil {
		t.Fatal("new domain not routed")
	}
	if e := set.Route("login.old.site"); e == nil {
		t.Fatal("old domain stopped routing")
	}
}

// An unnamed copy gets the first free <name>-N so the dialog never has to guess.
func TestDuplicatePhishletAutoName(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.MkdirAll("phishlets", 0o755); err != nil {
		t.Fatal(err)
	}
	src := `{"name":"o365-unified","phish_domain":"a.site","proxy_hosts":[{"phish_sub":"login","orig_sub":"login","domain":"microsoftonline.com","is_landing":true}]}`
	os.WriteFile(filepath.Join("phishlets", "o365-unified.json"), []byte(src), 0o644)
	os.WriteFile(filepath.Join("phishlets", "o365-unified-2.json"), []byte(src), 0o644)

	camps := proxy.NewCampaignStore(filepath.Join(dir, "data", "campaigns.json"))
	s := newTestServer(t)
	s.mgr = proxy.NewManager(s.store, proxy.NewLureStore(""), camps)

	req := httptest.NewRequest(http.MethodPost, "/api/phishlets/o365-unified/duplicate", strings.NewReader(`{"domain":"b.site"}`))
	req.SetPathValue("name", "o365-unified")
	rec := httptest.NewRecorder()
	s.handlePhishletDuplicate(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var res struct{ Name string }
	json.Unmarshal(rec.Body.Bytes(), &res)
	if res.Name != "o365-unified-3" {
		t.Fatalf("auto name = %q, want o365-unified-3", res.Name)
	}
}

// Duplicating onto an existing name must not silently overwrite it.
func TestDuplicatePhishletRejectsExistingName(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	os.MkdirAll("phishlets", 0o755)
	src := `{"name":"a","phish_domain":"a.site","proxy_hosts":[{"phish_sub":"login","orig_sub":"login","domain":"microsoftonline.com","is_landing":true}]}`
	os.WriteFile(filepath.Join("phishlets", "a.json"), []byte(src), 0o644)
	os.WriteFile(filepath.Join("phishlets", "b.json"), []byte(src), 0o644)

	camps := proxy.NewCampaignStore(filepath.Join(dir, "data", "campaigns.json"))
	s := newTestServer(t)
	s.mgr = proxy.NewManager(s.store, proxy.NewLureStore(""), camps)

	req := httptest.NewRequest(http.MethodPost, "/api/phishlets/a/duplicate", strings.NewReader(`{"name":"b","domain":"c.site"}`))
	req.SetPathValue("name", "a")
	rec := httptest.NewRecorder()
	s.handlePhishletDuplicate(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status %d, want 409: %s", rec.Code, rec.Body.String())
	}
}
