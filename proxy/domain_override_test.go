package proxy

import "testing"

// A phishlet names its domain in several places. Overriding only phish_domain
// leaves rewrite replacements and sub_filters pointing at the old name, which
// breaks the lure on the new domain.
func TestDomainOverrideRetargetsEveryOccurrence(t *testing.T) {
	const raw = `{
  "name": "t",
  "phish_domain": "old.example",
  "proxy_hosts": [
    {"phish_sub": "login", "orig_sub": "login", "domain": "up.example", "session": true}
  ],
  "rewrite": {
    "rules": [
      {"trigger": {"hostname": "up.example", "path": "*"},
       "search": "https://cdn.old.example", "replace": "https://cdn.old.example"}
    ]
  },
  "sub_filters": [
    {"triggers_on": "up.example",
     "search": "redirect_uri=https%3A%2F%2Fwww.old.example%2Fx",
     "replace": "redirect_uri=https%3A%2F%2Fwww.up.example%2Fx"}
  ]
}`

	cm := NewConfigManager()
	cm.SetDomainOverride("new.example")
	if err := cm.loadFromBytes([]byte(raw)); err != nil {
		t.Fatalf("load: %v", err)
	}
	p := cm.Get()
	if p.PhishDomain != "new.example" {
		t.Fatalf("phish_domain = %q", p.PhishDomain)
	}
	if got := p.Rewrite.Rules[0].Replace; got != "https://cdn.new.example" {
		t.Fatalf("rewrite replace = %q", got)
	}
	if got := p.SubFilters[0].Search; got != "redirect_uri=https%3A%2F%2Fwww.new.example%2Fx" {
		t.Fatalf("sub_filter search = %q", got)
	}
	if got := p.SubFilters[0].Replace; got != "redirect_uri=https%3A%2F%2Fwww.up.example%2Fx" {
		t.Fatalf("upstream sub_filter was rewritten: %q", got)
	}
	if got := p.ProxyHosts[0].Domain; got != "up.example" {
		t.Fatalf("upstream host was rewritten: %q", got)
	}
}

func TestNoOverrideLeavesPhishletAlone(t *testing.T) {
	cm := NewConfigManager()
	if err := cm.loadFromBytes([]byte(`{"name":"t","phish_domain":"keep.example",` + baseHosts + `}`)); err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := cm.Get().PhishDomain; got != "keep.example" {
		t.Fatalf("phish_domain = %q", got)
	}
}
