package proxy

import "testing"

// MSA quotes attributes differently per browser. A missed quote style leaves
// the integrity hash in place after the body is rewritten, and the browser
// then refuses every script because the hash no longer matches.
func TestReSRIStripsEveryQuoteStyle(t *testing.T) {
	cases := []string{
		`<script src="a.js" integrity="sha384-abc" nonce="n">`,
		`<script src="a.js" integrity='sha384-abc' nonce='n'>`,
		`<script src="a.js" integrity=sha384-abc nonce=n>`,
		`<script src="a.js" crossorigin="anonymous">`,
		`<script src="a.js" crossorigin='anonymous'>`,
		`<link rel="preconnect" href="https://x" crossorigin>`,
	}
	for _, in := range cases {
		out := reSRI.ReplaceAllString(in, "")
		if reSRI.MatchString(out) {
			t.Fatalf("not stripped: %s -> %s", in, out)
		}
		if !contains(out, "a.js") && !contains(out, "preconnect") {
			t.Fatalf("stripped too much: %s -> %s", in, out)
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 ||
		indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
