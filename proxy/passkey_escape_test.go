package proxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The passkey interstitial must never strand the victim: the script has to
// click the escape hatch ("other ways to sign in") and must stop hiding after
// one bounce so a tenant that enforces phishing-resistant auth can finish.
func TestO365PasskeyScriptEscapesAndGivesUp(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "phishlets", "o365-unified.json"))
	if err != nil {
		t.Fatalf("read phishlet: %v", err)
	}
	body := string(src)
	for _, want := range []string{
		"other ways to sign in",
		"use your password instead",
		"sessionStorage.setItem(SS",
		"if(t>1){st.disabled=true;return;}",
		"PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("phishlet missing %q", want)
		}
	}
	// The KMSI clicker stays in front of the passkey script on AAD only.
	// Checked on the phishlet source: the injected block is obfuscated per
	// request, so the markers only exist before ObfuscateHTML runs.
	e, _ := newCaptureEngine(t, body)
	var aadSrc, msaSrc string
	for _, r := range e.rewriteRules {
		if r.injectHTML == "" {
			continue
		}
		switch r.trigger.Hostname {
		case "login.microsoftonline.com":
			aadSrc = r.injectHTML
		case "login.live.com":
			msaSrc = r.injectHTML
		}
	}
	if aadSrc == "" || msaSrc == "" {
		t.Fatalf("inject_html missing: aad=%d msa=%d", len(aadSrc), len(msaSrc))
	}
	if strings.Index(aadSrc, "__evKmsi") == -1 || strings.Index(aadSrc, "__evKmsi") > strings.Index(aadSrc, "__evPk") {
		t.Fatal("KMSI script must come before the passkey script on AAD")
	}
	if strings.Contains(msaSrc, "__evKmsi") {
		t.Fatal("MSA must not carry the KMSI clicker")
	}
	page := "<html><body>x</body></html>"
	if got := e.applyRewriteRules(page, "login.microsoftonline.com", "login.t.local", "text/html", "/common/login"); !strings.Contains(got, "<script>") {
		t.Fatal("AAD page did not receive the injected scripts")
	}
}

// The shipped phishlet must be structurally sound: no duplicate proxy host, a
// real FQDN instead of mDNS .local, and the refresh cookies present.
func TestO365PhishletStructure(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "phishlets", "o365-unified.json"))
	if err != nil {
		t.Fatalf("read phishlet: %v", err)
	}
	e, _ := newCaptureEngine(t, string(src))
	p := e.config.Get()

	seen := map[string]bool{}
	for _, h := range p.ProxyHosts {
		k := h.PhishSub + "|" + h.Orig()
		if seen[k] {
			t.Fatalf("duplicate proxy host %s", k)
		}
		seen[k] = true
	}
	if strings.HasSuffix(p.PhishDomain, ".local") {
		t.Fatalf("phish_domain %q is mDNS territory", p.PhishDomain)
	}
	if p.RedirectURL == "" || p.RedirectIsDefault {
		t.Fatalf("redirect_url should be set explicitly, got %q (default=%v)", p.RedirectURL, p.RedirectIsDefault)
	}
	want := map[string]bool{"ESTSSC": true, "ESTSID": true, "stsservicecookie": true}
	for _, tok := range p.AuthTokens {
		if tok.Domain != "login.microsoftonline.com" && tok.Domain != ".login.microsoftonline.com" {
			continue
		}
		for _, k := range tok.Keys {
			delete(want, strings.Split(k, ":")[0])
		}
	}
	if len(want) > 0 {
		t.Fatalf("auth_tokens missing %v", want)
	}
}

// The extra GetCredentialType rewrites: a passwordless account must look like
// it has a password, and FIDO must be switched off in every shape Microsoft
// returns it.
func TestO365PasswordlessDowngrade(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "phishlets", "o365-unified.json"))
	if err != nil {
		t.Fatalf("read phishlet: %v", err)
	}
	e, _ := newCaptureEngine(t, string(src))
	body := `{"Credentials":{"HasPassword":false,"HasFido2":true,"IsFidoEnabled":true,"PrefCredential":7}}`
	got := e.applyRewriteRules(body, "login.microsoftonline.com", "login.t.local", "application/json", "/common/GetCredentialType")
	for _, want := range []string{`"HasPassword":true`, `"HasFido2":false`, `"IsFidoEnabled":false`, `"PrefCredential":1`} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s in %s", want, got)
		}
	}
}
