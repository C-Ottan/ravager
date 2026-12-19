package proxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The shipped o365 phishlet must downgrade a passkey-preferred account to the
// password step. Microsoft's GetCredentialType answer is what decides whether
// the browser jumps straight to the FIDO bridge; rewriting it is the only place
// the choice can be made, because the passkey tile is never rendered at all
// once PrefCredential is 7.
func TestO365PasskeyDowngradeRules(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "phishlets", "o365-unified.json"))
	if err != nil {
		t.Fatalf("read phishlet: %v", err)
	}
	e, _ := newCaptureEngine(t, string(src))

	body := `{"Username":"x@outlook.com","IfExistsResult":8,"Credentials":{"PrefCredential":7,"HasPassword":1,"HasFido":1,"FidoParams":{"AllowList":["abc"],"Hints":["hybrid"]}}}`
	for _, host := range []string{"login.live.com", "login.microsoftonline.com"} {
		got := e.applyRewriteRules(body, host, "login.t.local", "application/json", "/common/GetCredentialType")
		if !strings.Contains(got, `"PrefCredential":1`) {
			t.Fatalf("%s: PrefCredential not downgraded: %s", host, got)
		}
		if strings.Contains(got, `"HasFido":1`) {
			t.Fatalf("%s: HasFido still set: %s", host, got)
		}
		if strings.Contains(got, "AllowList") {
			t.Fatalf("%s: FidoParams not stripped: %s", host, got)
		}
		if !strings.Contains(got, `"IfExistsResult":0`) {
			t.Fatalf("%s: IfExistsResult not reset: %s", host, got)
		}
		if !strings.Contains(got, `"HasPassword":1`) {
			t.Fatalf("%s: HasPassword clobbered: %s", host, got)
		}
	}

	// A response with no passkey must come back byte-identical.
	plain := `{"Username":"y@outlook.com","IfExistsResult":0,"Credentials":{"PrefCredential":1,"HasPassword":1,"HasFido":0}}`
	if got := e.applyRewriteRules(plain, "login.live.com", "login.t.local", "application/json", "/common/GetCredentialType"); got != plain {
		t.Fatalf("non-passkey response changed: %s", got)
	}
	// A different path is untouched.
	if got := e.applyRewriteRules(body, "login.live.com", "login.t.local", "application/json", "/common/oauth2/v2.0/authorize"); got != body {
		t.Fatalf("rule leaked to another path: %s", got)
	}
}
