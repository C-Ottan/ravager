package proxy

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

// An uploaded image is served from the phish host at /__lbg, so the style
// accepts a root-relative path as well as a full URL.
func TestLoginBackgroundAcceptsUploadedPath(t *testing.T) {
	got := loginBackgroundStyle("/__lbg")
	if !strings.Contains(got, `url("/__lbg")`) {
		t.Fatalf("uploaded path not accepted: %q", got)
	}
}

// serveLoginBg returns the stored bytes with an image content type, and 404s
// when nothing was uploaded. It runs before botguard so the login page can
// always fetch the picture.
func TestServeLoginBg(t *testing.T) {
	dir := t.TempDir()
	store := NewDataStore(dir, nil)
	cm := NewConfigManager()
	if err := cm.loadFromBytes([]byte(`{"name":"t","phish_domain":"t.local",` + baseHosts + `}`)); err != nil {
		t.Fatalf("load phishlet: %v", err)
	}
	e, err := NewEngine(cm, store, NewLureStore(""))
	if err != nil {
		t.Fatalf("engine: %v", err)
	}

	// Nothing uploaded yet.
	r := httptest.NewRequest(http.MethodGet, "https://login.t.local/__lbg", nil)
	rec := httptest.NewRecorder()
	if !e.serveLoginBg(rec, r) {
		t.Fatal("path should be handled")
	}
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 before upload, got %d", rec.Code)
	}

	// A tiny PNG header is enough for DetectContentType to say image/png.
	png := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0}
	if err := os.WriteFile(filepath.Join(dir, "loginbg.img"), png, 0o644); err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRequest(http.MethodGet, "https://login.t.local/__lbg", nil)
	rec = httptest.NewRecorder()
	if !e.serveLoginBg(rec, r) {
		t.Fatal("path should be handled")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "image/png" {
		t.Fatalf("content type = %q", ct)
	}
	if !bytes.Equal(rec.Body.Bytes(), png) {
		t.Fatal("body mismatch")
	}

	// An unrelated path is left alone.
	if e.serveLoginBg(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://login.t.local/x", nil)) {
		t.Fatal("unrelated path should not be handled")
	}
}
