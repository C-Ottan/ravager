package proxy

import (
	"strings"
	"testing"
)

// A POST body that carries a phish host must reach Microsoft with the real
// host restored. The passkey (FIDO) hand-off posts postBackUrl and Microsoft
// answers AADSTS135004 when it sees the phish domain there.
func TestRestoreTokenBodyRewritesPostBackUrl(t *testing.T) {
	e := mustEngine(t, `{"name":"o365","phish_domain":"phish.test.local","proxy_hosts":[{"phish_sub":"login","orig_sub":"login","domain":"microsoftonline.com","is_landing":true},{"phish_sub":"loginlive","orig_sub":"login","domain":"live.com"}]}`)
	body := []byte("postBackUrl=https%3A%2F%2Flogin.phish.test.local%2Fcommon%2Flogin&postBackUrlMsa=https%3A%2F%2Floginlive.phish.test.local%2Fppsecure%2Fpartnerpost.srf")
	got := string(e.restoreTokenBody(body))
	if !strings.Contains(got, "login.microsoftonline.com") {
		t.Fatalf("postBackUrl not restored: %s", got)
	}
	if !strings.Contains(got, "login.live.com") {
		t.Fatalf("postBackUrlMsa not restored: %s", got)
	}
	if strings.Contains(got, "phish.test.local") {
		t.Fatalf("phish host left in body: %s", got)
	}
}

// login.microsoft.com is Microsoft's alias for the login host: pages that
// reference it must be rewritten onto the landing host so the browser stays
// on the proxy.
func TestLoginMicrosoftAliasRewritten(t *testing.T) {
	e := mustEngine(t, `{"name":"o365","phish_domain":"phish.test.local","proxy_hosts":[{"phish_sub":"login","orig_sub":"login","domain":"microsoftonline.com","is_landing":true}]}`)
	body := `{"urlFidoLogin":"https://login.microsoft.com/common/fido/get?uiflavor=Web"}`
	out := body
	for _, ap := range e.autoPairs {
		if strings.Contains(out, ap.orig) {
			out = strings.ReplaceAll(out, ap.orig, ap.phish)
		}
	}
	if !strings.Contains(out, "https://login.phish.test.local/common/fido/get") {
		t.Fatalf("alias not rewritten: %s", out)
	}
}
