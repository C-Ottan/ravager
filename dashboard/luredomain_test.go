package dashboard

import (
	"os"
	"path/filepath"
	"testing"

	"ravager/proxy"
)

// Every lure row carries the phish domain it answers on, so a link is never
// copied for the wrong campaign: the campaign's bound domain wins, and a
// phishlet with no campaign falls back to its own phish_domain.
func TestLureRowsCarryDomain(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.MkdirAll("phishlets", 0o755); err != nil {
		t.Fatal(err)
	}
	for name, dom := range map[string]string{"one": "first.site", "two": "second.site"} {
		src := `{"name":"` + name + `","phish_domain":"` + dom + `",
			"proxy_hosts":[{"phish_sub":"login","orig_sub":"login","domain":"microsoftonline.com","is_landing":true}]}`
		if err := os.WriteFile(filepath.Join("phishlets", name+".json"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	camps := proxy.NewCampaignStore(filepath.Join(dir, "data", "campaigns.json"))
	if err := camps.Put(proxy.Campaign{Phishlet: "one", Domain: "bound.site", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	lures := proxy.NewLureStore(filepath.Join(dir, "data"))
	l1, err := lures.AddWithSub("one", "login", "/a", "")
	if err != nil {
		t.Fatal(err)
	}
	l2, err := lures.AddWithSub("two", "", "/b", "")
	if err != nil {
		t.Fatal(err)
	}

	s := newTestServer(t)
	s.lures = lures
	s.mgr = proxy.NewManager(s.store, lures, camps)
	if err := s.mgr.Build(); err != nil {
		t.Fatal(err)
	}

	rows := s.lureRows([]*proxy.Lure{l1, l2})
	if len(rows) != 2 {
		t.Fatalf("got %d rows", len(rows))
	}
	if rows[0].Domain != "bound.site" {
		t.Fatalf("campaign lure domain = %q, want bound.site", rows[0].Domain)
	}
	if rows[0].Host != "login.bound.site" {
		t.Fatalf("campaign lure host = %q", rows[0].Host)
	}
	if rows[1].Domain != "second.site" {
		t.Fatalf("unbound lure domain = %q, want second.site", rows[1].Domain)
	}
}
