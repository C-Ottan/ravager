package proxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The sign-in page embeds oGetCredTypeResult (the same JSON the XHR returns)
// inside the HTML. The page script routes from that inline state, so the
// application/json rules never touch it; the downgrade has to land on
// text/html too or the browser goes to bridge/fido from page state.
func TestO365InlineCredTypeDowngraded(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "phishlets", "o365-unified.json"))
	if err != nil {
		t.Fatalf("read phishlet: %v", err)
	}
	e, _ := newCaptureEngine(t, string(src))

	page := `<html><body><script>var oGetCredTypeResult={"AcmaProperties":{"PasswordRecoveryUrl":"https://login.local.test/9188040d/bridge/fido"},"Credentials":{"FidoParams":{"AllowList":["x"],"Hints":["hybrid"]},"HasFido":1,"HasPassword":1,"PrefCredential":7},"IfExistsResult":8};</script></body></html>`
	for _, host := range []string{"login.live.com", "login.microsoftonline.com"} {
		got := e.applyRewriteRules(page, host, "login.t.local", "text/html", "/oauth20_authorize.srf")
		for _, want := range []string{
			`"PrefCredential":1`,
			`"HasFido":0`,
			`"FidoParams":null`,
			`"IfExistsResult":0`,
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("%s: inline cred type missing %s\n%s", host, want, got)
			}
		}
		if strings.Contains(got, `"PrefCredential":7`) || strings.Contains(got, `"IfExistsResult":8`) {
			t.Fatalf("%s: inline cred type still passkey-preferred: %s", host, got)
		}
	}
}
