package tls

import "testing"

// Let's Encrypt's intermediates carry an opaque CommonName (YE2, R10, E5) with
// the brand in Organization. The panel must show the brand, not the code.
func TestIssuerLabel(t *testing.T) {
	cases := []struct {
		org  []string
		cn   string
		want string
	}{
		{[]string{"Let's Encrypt"}, "YE2", "Let's Encrypt YE2"},
		{[]string{"Let's Encrypt"}, "R10", "Let's Encrypt R10"},
		{[]string{"Let's Encrypt"}, "", "Let's Encrypt"},
		{[]string{"Let's Encrypt"}, "Let's Encrypt", "Let's Encrypt"},
		{nil, "YE2", "YE2"},
		{[]string{"Cloudflare, Inc."}, "Cloudflare Inc ECC CA-3", "Cloudflare, Inc. Cloudflare Inc ECC CA-3"},
		{[]string{"  Let's Encrypt  "}, " YE2 ", "Let's Encrypt YE2"},
		{[]string{""}, "YE2", "YE2"},
		{nil, "", ""},
	}
	for _, c := range cases {
		if got := IssuerLabel(c.org, c.cn); got != c.want {
			t.Errorf("IssuerLabel(%v, %q) = %q, want %q", c.org, c.cn, got, c.want)
		}
	}
}
