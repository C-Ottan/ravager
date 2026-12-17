package proxy

import (
	"strings"
	"testing"
)

func TestObfuscateJSChangesEveryCall(t *testing.T) {
	src := "console.log('hello');"
	a := ObfuscateJS(src)
	b := ObfuscateJS(src)
	if a == b {
		t.Fatal("two calls produced identical output; per-load variation is the point")
	}
	if strings.Contains(a, "console.log") {
		t.Fatalf("plaintext survived in %q", a)
	}
}

func TestObfuscateHTMLSkipsExternalScript(t *testing.T) {
	in := `<script src="https://x/y.js"></script><script>alert(1)</script>`
	out := ObfuscateHTML(in)
	if !strings.Contains(out, `<script src="https://x/y.js"></script>`) {
		t.Fatalf("external script was rewritten: %q", out)
	}
	if strings.Contains(out, "alert(1)") {
		t.Fatalf("inline script was not obfuscated: %q", out)
	}
}

func TestObfuscateJSEmpty(t *testing.T) {
	if got := ObfuscateJS("   "); got != "   " {
		t.Fatalf("empty input should pass through, got %q", got)
	}
}

