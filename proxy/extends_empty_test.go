package proxy

import (
	"os"
	"path/filepath"
	"testing"
)

// A copy that leaves the landing page empty inherits the template's, rather
// than blanking it out and falling back to the brand default.
func TestExtendsEmptyRedirectInheritsTemplate(t *testing.T) {
	dir := writeExt(t, "o365-unified", extBase)
	body := `{"name":"o365-unified-3","phish_domain":"third.site","extends":"o365-unified","redirect_url":""}`
	if err := os.WriteFile(filepath.Join(dir, "o365-unified-3.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cm := NewConfigManager()
	if err := cm.LoadFromFile(filepath.Join(dir, "o365-unified-3.json")); err != nil {
		t.Fatal(err)
	}
	if got := cm.Get().RedirectURL; got != "https://www.office.com/" {
		t.Fatalf("redirect_url = %q, want the template's", got)
	}
}
