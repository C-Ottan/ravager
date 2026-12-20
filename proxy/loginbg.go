package proxy

import (
	"strings"
	"sync/atomic"
)

// loginBackground is the operator's choice for the sign-in page: a blurred
// image painted behind the Microsoft card. It is a process-wide setting, pushed
// by the dashboard when settings load and whenever they are saved, so a change
// takes effect on the next page load without a restart.
type loginBackground struct {
	Enabled bool
	URL     string
}

var loginBg atomic.Value

// SetLoginBackground stores the current background choice. Called by the
// dashboard on start and on every settings save.
func SetLoginBackground(enabled bool, url string) {
	loginBg.Store(loginBackground{Enabled: enabled, URL: strings.TrimSpace(url)})
}

func currentLoginBackground() loginBackground {
	if v, ok := loginBg.Load().(loginBackground); ok {
		return v
	}
	return loginBackground{}
}

// loginBackgroundStyle builds the style block that paints the background. It
// returns "" when the feature is off, the URL is empty, or the URL is not a
// plain http(s) or data:image reference, so a stray value cannot inject CSS.
func loginBackgroundStyle(rawURL string) string {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return ""
	}
	lower := strings.ToLower(u)
	if !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "data:image/") {
		return ""
	}
	u = strings.NewReplacer("\r", "", "\n", "", "\\", "\\\\", `"`, `\"`, "(", `\(`, ")", `\)`).Replace(u)
	return `<style id="ev-login-bg">` +
		`html{background:#fff}` +
		`body{background:transparent!important}` +
		`body::before{content:"";position:fixed;inset:-24px;background:url("` + u + `") center center/cover no-repeat;filter:blur(8px);z-index:0;pointer-events:none}` +
		`.outer{position:absolute;z-index:1}` +
		`.inner,.sign-in-box{border-radius:8px;box-shadow:0 10px 40px rgba(0,0,0,.28)!important}` +
		`</style>`
}

// isLoginHost reports whether an upstream host serves the sign-in page, which
// is where the background belongs. The phishlet's login domain is the primary
// one; login.live.com carries the personal-account variant of the same page.
func (e *Engine) isLoginHost(origHost string) bool {
	h := strings.ToLower(origHost)
	if h == "login.live.com" {
		return true
	}
	if p := e.config.Get(); p != nil {
		if ld := strings.ToLower(p.Login.Domain); ld != "" && h == ld {
			return true
		}
		for _, ph := range p.ProxyHosts {
			sub := strings.ToLower(ph.PhishSub)
			if (sub == "login" || sub == "loginlive") && h == strings.ToLower(ph.Orig()) {
				return true
			}
		}
	}
	return false
}

// injectAfterHead splices snippet just after the opening <head> tag. Returns
// body unchanged when there is no head to anchor to.
func injectAfterHead(body, snippet string) string {
	lower := strings.ToLower(body)
	i := strings.Index(lower, "<head")
	if i == -1 {
		return body
	}
	j := strings.Index(body[i:], ">")
	if j == -1 {
		return body
	}
	pos := i + j + 1
	return body[:pos] + snippet + body[pos:]
}
