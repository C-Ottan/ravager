package proxy

import (
	"strings"
	"testing"
)

// The background is off by default and only paints when the operator turns it
// on with a usable image URL.
func TestLoginBackgroundStyle(t *testing.T) {
	if got := loginBackgroundStyle(""); got != "" {
		t.Fatalf("empty url should produce no style, got %q", got)
	}
	if got := loginBackgroundStyle("javascript:alert(1)"); got != "" {
		t.Fatalf("non-http url should be rejected, got %q", got)
	}
	got := loginBackgroundStyle("https://cdn.example/bg.jpg")
	if !strings.Contains(got, "https://cdn.example/bg.jpg") || !strings.Contains(got, "body::before") {
		t.Fatalf("style missing url or rule: %q", got)
	}
	if !strings.Contains(got, "blur(") {
		t.Fatal("background is not blurred")
	}
	// A quote or paren in the URL cannot break out of the CSS url().
	got = loginBackgroundStyle(`https://cdn.example/a"b(c).jpg`)
	if strings.Count(got, "url(\"") != 1 || !strings.Contains(got, `\"`) {
		t.Fatalf("url not escaped: %q", got)
	}
}

// Only the sign-in hosts carry the background: the phishlet's login domain and
// login.live.com. A content host (office.com, outlook) must stay untouched.
func TestLoginBackgroundOnlyOnLoginHosts(t *testing.T) {
	e, _ := newCaptureEngine(t, `{"name":"t","phish_domain":"t.local",`+baseHosts+`}`)
	if !e.isLoginHost("login.microsoftonline.com") {
		t.Fatal("login.microsoftonline.com should be a login host")
	}
	if !e.isLoginHost("login.live.com") {
		t.Fatal("login.live.com should be a login host")
	}
	if e.isLoginHost("www.office.com") {
		t.Fatal("www.office.com is not a login host")
	}
}

// The toggle is process-wide: off means the page is untouched, on means the
// style lands right after <head>.
func TestLoginBackgroundToggle(t *testing.T) {
	SetLoginBackground(false, "https://cdn.example/bg.jpg")
	if bg := currentLoginBackground(); bg.Enabled {
		t.Fatal("background should start disabled")
	}
	SetLoginBackground(true, "https://cdn.example/bg.jpg")
	bg := currentLoginBackground()
	if !bg.Enabled || bg.URL == "" {
		t.Fatalf("background not stored: %+v", bg)
	}
	SetLoginBackground(false, "")
}

func TestInjectAfterHead(t *testing.T) {
	body := `<html><head><script>x</script></head><body>hi</body></html>`
	got := injectAfterHead(body, `<style id="ev-login-bg"></style>`)
	if !strings.HasPrefix(got, `<html><head><style id="ev-login-bg"></style>`) {
		t.Fatalf("style not spliced after head: %q", got)
	}
	if injectAfterHead("<body>no head</body>", "x") != "<body>no head</body>" {
		t.Fatal("body without head should be returned unchanged")
	}
}
