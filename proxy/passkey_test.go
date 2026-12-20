package proxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The shipped o365 phishlet hides the passkey tile so a victim who has a
// passkey still lands on the password form: WebAuthn is bound to the origin,
// so an assertion made on the phish host is rejected upstream. The script must
// ride on both the AAD host and the MSA host, and nowhere else.
func TestO365PasskeySuppressionInjected(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "phishlets", "o365-unified.json"))
	if err != nil {
		t.Fatalf("read phishlet: %v", err)
	}
	e, _ := newCaptureEngine(t, string(src))

	page := "<html><body>x</body></html>"
	for _, host := range []string{"login.microsoftonline.com", "login.live.com"} {
		got := e.applyRewriteRules(page, host, "login.t.local", "text/html", "/common/login")
		if got == page || !strings.Contains(got, "<script>") {
			t.Fatalf("%s: passkey script not injected", host)
		}
	}

	if got := e.applyRewriteRules(page, "www.office.com", "www.t.local", "text/html", "/"); got != page {
		t.Fatalf("office.com should not carry the passkey script")
	}
	if got := e.applyRewriteRules(page, "login.microsoftonline.com", "login.t.local", "application/json", "/x"); got != page {
		t.Fatalf("non-html response should not be rewritten")
	}
}

// The suppression script must be present verbatim in the phishlet source, so a
// hand edit to the JSON cannot silently drop the tile selector or the fallback.
func TestO365PasskeyScriptSource(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "phishlets", "o365-unified.json"))
	if err != nil {
		t.Fatalf("read phishlet: %v", err)
	}
	body := string(src)
	for _, want := range []string{
		"__evPk",
		"data-test-cred-id",
		"isUserVerifyingPlatformAuthenticatorAvailable",
		"autocomplete*=",
		"webauthn",
		"sessionStorage",
		"evpk-go",
		"MutationObserver",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("phishlet missing %q", want)
		}
	}
	if n := strings.Count(body, "if(window.__evPk)return"); n != 2 {
		t.Fatalf("passkey script present %d times, want 2 (AAD + MSA)", n)
	}
}
