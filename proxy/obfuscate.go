// ── proxy/obfuscate.go ───────────────────────────────────────
package proxy

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"regexp"
	"strconv"
	"strings"
)

// reInlineScript matches a <script> block. The body is captured so it can be
// replaced; scripts with a src attribute carry no inline code and are skipped.
var reInlineScript = regexp.MustCompile(`(?is)<script(\s[^>]*)?>(.*?)</script>`)

// ObfuscateHTML rewrites every inline <script> block in html through
// ObfuscateJS. A script with a src attribute is left alone: its body is empty
// and the code lives in an external file the proxy does not control.
func ObfuscateHTML(html string) string {
	return reInlineScript.ReplaceAllStringFunc(html, func(m string) string {
		sub := reInlineScript.FindStringSubmatch(m)
		if len(sub) < 3 {
			return m
		}
		attrs, body := sub[1], sub[2]
		if strings.Contains(strings.ToLower(attrs), "src=") {
			return m
		}
		if strings.TrimSpace(body) == "" {
			return m
		}
		return "<script" + attrs + ">" + ObfuscateJS(body) + "</script>"
	})
}

// ObfuscateJS wraps src in a loader that rebuilds and evals it at runtime.
// The encoding method, the XOR key and every identifier are chosen per call,
// so the same script produces a different byte sequence on every page load
// and cannot be matched by a static signature.
func ObfuscateJS(src string) string {
	if strings.TrimSpace(src) == "" {
		return src
	}
	raw := []byte(src)
	name := randIdent()
	switch randInt(4) {
	case 0:
		// char-code array
		return "(function(){var " + name + "=" + byteArray(raw) + ";eval(decodeURIComponent(escape(String.fromCharCode.apply(null," + name + "))))})()"
	case 1:
		// hex string
		h := hex.EncodeToString(raw)
		return "(function(){var " + name + "=\"" + h + "\"," + name + "s=\"\";for(var i=0;i<" + name + ".length;i+=2)" + name + "s+=String.fromCharCode(parseInt(" + name + ".substr(i,2),16));eval(decodeURIComponent(escape(" + name + "s)))})()"
	case 2:
		// base64
		return "(function(){var " + name + "=atob(\"" + base64.StdEncoding.EncodeToString(raw) + "\");eval(decodeURIComponent(escape(" + name + ")))})()"
	default:
		// XOR char-code array
		key := randInt(255) + 1
		x := make([]byte, len(raw))
		for i, b := range raw {
			x[i] = b ^ byte(key)
		}
		return "(function(){var " + name + "=" + byteArray(x) + "," + name + "k=" + strconv.Itoa(key) + "," + name + "s=\"\";for(var i=0;i<" + name + ".length;i++)" + name + "s+=String.fromCharCode(" + name + "[i]^" + name + "k);eval(decodeURIComponent(escape(" + name + "s)))})()"
	}
}

func byteArray(b []byte) string {
	var sb strings.Builder
	sb.WriteByte('[')
	for i, v := range b {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(strconv.Itoa(int(v)))
	}
	sb.WriteByte(']')
	return sb.String()
}

func randInt(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

func randIdent() string {
	b := make([]byte, 4)
	rand.Read(b)
	return "_0x" + hex.EncodeToString(b)
}

