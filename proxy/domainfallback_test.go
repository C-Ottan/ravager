package proxy

import "testing"

func TestParsePhishletDomainFallback(t *testing.T) {
	data := []byte(`{"name":"x","proxy_hosts":[{"phish_sub":"login","orig_sub":"login","domain":"login.example.com","session":true,"is_landing":true}],"auth_urls":["/"]}`)
	if _, err := ParsePhishlet(data); err == nil {
		t.Fatal("expected phish_domain error")
	}
	p, err := ParsePhishletDomain(data, "test.local")
	if err != nil {
		t.Fatalf("fallback failed: %v", err)
	}
	if p.PhishDomain != "test.local" {
		t.Fatalf("got %q", p.PhishDomain)
	}
}
