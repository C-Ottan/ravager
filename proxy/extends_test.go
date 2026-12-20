package proxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const extBase = `{
  "name": "o365-unified",
  "brand": "microsoft",
  "phish_domain": "base.site",
  "redirect_url": "https://www.office.com/",
  "proxy_hosts": [
    {"phish_sub":"login","orig_sub":"login","domain":"microsoftonline.com","is_landing":true},
    {"phish_sub":"www","orig_sub":"www","domain":"office.com"}
  ],
  "rewrite": {"rules":[
    {"trigger":{"hostname":"login.microsoftonline.com","path":"*"},"search":"</body>",
     "options":{"inject_html":"<script>window.__evPk=1;</script>"}}
  ]}
}`

const extCopy = `{
  "name": "o365-unified-3",
  "phish_domain": "third.site",
  "extends": "o365-unified"
}`

func writeExt(t *testing.T, name, body string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// A copy that names its template inherits every behaviour field and keeps only
// its own identity, so one edit to the template reaches this domain.
func TestExtendsInheritsBehaviour(t *testing.T) {
	dir := writeExt(t, "o365-unified", extBase)
	if err := os.WriteFile(filepath.Join(dir, "o365-unified-3.json"), []byte(extCopy), 0o644); err != nil {
		t.Fatal(err)
	}

	cm := NewConfigManager()
	if err := cm.LoadFromFile(filepath.Join(dir, "o365-unified-3.json")); err != nil {
		t.Fatal(err)
	}
	p := cm.Get()
	if p.Name != "o365-unified-3" {
		t.Fatalf("name = %q", p.Name)
	}
	if p.PhishDomain != "third.site" {
		t.Fatalf("phish_domain = %q, want third.site", p.PhishDomain)
	}
	if len(p.ProxyHosts) != 2 {
		t.Fatalf("hosts = %d, want 2 from the template", len(p.ProxyHosts))
	}
	if len(p.Rewrite.Rules) != 1 {
		t.Fatalf("rewrite rules = %d, want 1 from the template", len(p.Rewrite.Rules))
	}
	if p.Brand != "microsoft" {
		t.Fatalf("brand = %q, want the template's", p.Brand)
	}
}

// The copy's own landing page and brand win over the template's.
func TestExtendsCopyKeepsIdentityFields(t *testing.T) {
	dir := writeExt(t, "o365-unified", extBase)
	body := `{"name":"o365-unified-3","phish_domain":"third.site","extends":"o365-unified",
		"redirect_url":"https://files.example.net/report.pdf","brand":"generic"}`
	if err := os.WriteFile(filepath.Join(dir, "o365-unified-3.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	cm := NewConfigManager()
	if err := cm.LoadFromFile(filepath.Join(dir, "o365-unified-3.json")); err != nil {
		t.Fatal(err)
	}
	p := cm.Get()
	if p.RedirectURL != "https://files.example.net/report.pdf" {
		t.Fatalf("redirect_url = %q, want the copy's", p.RedirectURL)
	}
	if p.Brand != "generic" {
		t.Fatalf("brand = %q, want the copy's", p.Brand)
	}
}

// Editing the template is picked up by every copy on the next load: the copy
// file itself never changes.
func TestExtendsTemplateEditReachesCopy(t *testing.T) {
	dir := writeExt(t, "o365-unified", extBase)
	if err := os.WriteFile(filepath.Join(dir, "o365-unified-3.json"), []byte(extCopy), 0o644); err != nil {
		t.Fatal(err)
	}

	cm := NewConfigManager()
	if err := cm.LoadFromFile(filepath.Join(dir, "o365-unified-3.json")); err != nil {
		t.Fatal(err)
	}
	if n := len(cm.Get().Rewrite.Rules); n != 1 {
		t.Fatalf("rules = %d, want 1", n)
	}

	// The template gains a second rule.
	updated := strings.Replace(extBase, `"rules":[`,
		`"rules":[
    {"trigger":{"hostname":"login.microsoftonline.com","path":"*GetCredentialType*"},"search":"\"HasFido\":1",
     "options":{"regex":true,"inject_html":"<script>window.__evPk2=1;</script>"}},`, 1)
	if err := os.WriteFile(filepath.Join(dir, "o365-unified.json"), []byte(updated), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := cm.LoadFromFile(filepath.Join(dir, "o365-unified-3.json")); err != nil {
		t.Fatal(err)
	}
	if n := len(cm.Get().Rewrite.Rules); n != 2 {
		t.Fatalf("rules after template edit = %d, want 2", n)
	}
}

// A copy with no "extends" field still inherits from the template its name
// points at: o365-unified-3 -> o365-unified. This is what makes the copies
// already on a server inherit without being edited.
func TestExtendsFallsBackToNamePrefix(t *testing.T) {
	dir := writeExt(t, "o365-unified", extBase)
	body := `{"name":"o365-unified-4","phish_domain":"fourth.site"}`
	if err := os.WriteFile(filepath.Join(dir, "o365-unified-4.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	cm := NewConfigManager()
	if err := cm.LoadFromFile(filepath.Join(dir, "o365-unified-4.json")); err != nil {
		t.Fatal(err)
	}
	p := cm.Get()
	if len(p.ProxyHosts) != 2 || len(p.Rewrite.Rules) != 1 {
		t.Fatalf("prefix fallback did not inherit: hosts=%d rules=%d", len(p.ProxyHosts), len(p.Rewrite.Rules))
	}
	if p.PhishDomain != "fourth.site" {
		t.Fatalf("phish_domain = %q", p.PhishDomain)
	}
}

// A template is never its own base, and a name with no copy suffix is a
// template, not a copy.
func TestExtendsTemplateDoesNotInherit(t *testing.T) {
	if got := baseFromName("o365-unified"); got != "" {
		t.Fatalf("baseFromName(o365-unified) = %q, want empty", got)
	}
	if got := baseFromName("o365-unified-3"); got != "o365-unified" {
		t.Fatalf("baseFromName(o365-unified-3) = %q", got)
	}
	if got := baseFromName("o365-unified-copy"); got != "o365-unified" {
		t.Fatalf("baseFromName(o365-unified-copy) = %q", got)
	}
	if got := baseFromName("o365-unified-extra"); got != "" {
		t.Fatalf("baseFromName(o365-unified-extra) = %q, want empty", got)
	}
}

// A Google copy inherits from the Google template, never from the Office one.
func TestExtendsIsPerTemplate(t *testing.T) {
	dir := t.TempDir()
	office := `{"name":"o365-unified","phish_domain":"office.site",
		"proxy_hosts":[{"phish_sub":"login","orig_sub":"login","domain":"microsoftonline.com","is_landing":true}],
		"rewrite":{"rules":[{"trigger":{"hostname":"login.microsoftonline.com","path":"*"},"search":"</body>","options":{"inject_html":"<script>window.__evPk=1;</script>"}}]}}`
	google := `{"name":"gsuite-unified","phish_domain":"google.site",
		"proxy_hosts":[{"phish_sub":"accounts","orig_sub":"accounts","domain":"google.com","is_landing":true}],
		"rewrite":{"rules":[]}}`
	os.WriteFile(filepath.Join(dir, "o365-unified.json"), []byte(office), 0o644)
	os.WriteFile(filepath.Join(dir, "gsuite-unified.json"), []byte(google), 0o644)
	os.WriteFile(filepath.Join(dir, "gsuite-unified-2.json"), []byte(`{"name":"gsuite-unified-2","phish_domain":"g2.site"}`), 0o644)

	cm := NewConfigManager()
	if err := cm.LoadFromFile(filepath.Join(dir, "gsuite-unified-2.json")); err != nil {
		t.Fatal(err)
	}
	p := cm.Get()
	if len(p.ProxyHosts) != 1 || p.ProxyHosts[0].Domain != "google.com" {
		t.Fatalf("google copy took the wrong template: %+v", p.ProxyHosts)
	}
	if len(p.Rewrite.Rules) != 0 {
		t.Fatalf("google copy picked up office rules: %d", len(p.Rewrite.Rules))
	}
}

// A fat copy with no template on disk still runs on its own content.
func TestExtendsMissingTemplateFallsBack(t *testing.T) {
	dir := writeExt(t, "o365-unified-9", `{"name":"o365-unified-9","phish_domain":"ninth.site",
		"proxy_hosts":[{"phish_sub":"login","orig_sub":"login","domain":"microsoftonline.com","is_landing":true}]}`)

	cm := NewConfigManager()
	if err := cm.LoadFromFile(filepath.Join(dir, "o365-unified-9.json")); err != nil {
		t.Fatal(err)
	}
	if len(cm.Get().ProxyHosts) != 1 {
		t.Fatalf("fat copy lost its own hosts")
	}
}

// A thin copy whose template is missing must say so, not run with no hosts.
func TestExtendsThinCopyMissingTemplateErrors(t *testing.T) {
	dir := writeExt(t, "o365-unified-9", `{"name":"o365-unified-9","phish_domain":"ninth.site","extends":"o365-unified"}`)

	cm := NewConfigManager()
	err := cm.LoadFromFile(filepath.Join(dir, "o365-unified-9.json"))
	if err == nil {
		t.Fatal("expected an error for a thin copy with no template")
	}
	if !strings.Contains(err.Error(), "extends") {
		t.Fatalf("error = %v, want it to name the missing template", err)
	}
}

// The resolved file handed to the dashboard editor carries the template's
// hosts and keeps the "extends" link, so saving it back does not flatten it.
func TestResolvePhishletFileKeepsExtends(t *testing.T) {
	dir := writeExt(t, "o365-unified", extBase)
	if err := os.WriteFile(filepath.Join(dir, "o365-unified-3.json"), []byte(extCopy), 0o644); err != nil {
		t.Fatal(err)
	}
	data, err := ResolvePhishletFile(filepath.Join(dir, "o365-unified-3.json"))
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	if out["extends"] != "o365-unified" {
		t.Fatalf("extends = %v, want it kept", out["extends"])
	}
	if hosts, _ := out["proxy_hosts"].([]any); len(hosts) != 2 {
		t.Fatalf("hosts = %v, want the template's 2", out["proxy_hosts"])
	}
	if out["phish_domain"] != "third.site" {
		t.Fatalf("phish_domain = %v", out["phish_domain"])
	}
}
