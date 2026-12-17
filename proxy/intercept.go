// ── proxy/intercept.go ───────────────────────────────────────
package proxy

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// InterceptRule short-circuits a request before it reaches upstream. Exactly
// one action may be set: serve a local file, block with a status, or redirect.
type InterceptRule struct {
	Trigger  Trigger  `json:"trigger"`
	File     string   `json:"file"`
	Block    int      `json:"block"`
	Status   int      `json:"status"`
	Body     string   `json:"body"`
	Redirect string   `json:"redirect"`
	Mimes    []string `json:"mime_types"`
}

type InterceptConfig struct {
	Requests []InterceptRule `json:"requests"`
}

type compiledIntercept struct {
	trigger  *Trigger
	body     []byte
	ct       string
	status   int
	redirect string
}

// compileIntercept validates a rule and loads any local payload at build time.
func compileIntercept(r *InterceptRule) (compiledIntercept, error) {
	ci := compiledIntercept{trigger: &r.Trigger, status: r.Status}

	if r.File != "" {
		clean := filepath.Clean(r.File)
		if strings.HasPrefix(clean, "..") {
			return ci, fmt.Errorf("intercept file %q escapes phishlet dir", r.File)
		}
		data, err := os.ReadFile(clean)
		if err != nil {
			return ci, fmt.Errorf("intercept file %q: %w", r.File, err)
		}
		ci.body = data
		ci.ct = mimeByExt(clean)
	} else if r.Body != "" {
		ci.body = []byte(r.Body)
		ci.ct = "text/plain; charset=utf-8"
	}

	switch {
	case r.Redirect != "":
		ci.redirect = r.Redirect
		if ci.status == 0 {
			ci.status = http.StatusFound
		}
	case r.Block != 0:
		ci.status = r.Block
		if ci.body == nil {
			ci.ct = "text/plain; charset=utf-8"
		}
	case ci.body != nil:
		if ci.status == 0 {
			ci.status = http.StatusOK
		}
	default:
		return ci, fmt.Errorf("intercept rule has no action (file, block, body or redirect)")
	}
	return ci, nil
}

func mimeByExt(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".js":
		return "application/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".json":
		return "application/json; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	case ".html":
		return "text/html; charset=utf-8"
	default:
		return "text/plain; charset=utf-8"
	}
}

// matchIntercept returns the first rule whose trigger accepts the request.
// A trigger's hostname is matched against both the phishing host and the
// upstream host it maps to, so a rule can be written either way.
func (e *Engine) matchIntercept(r *http.Request) *compiledIntercept {
	if len(e.intercepts) == 0 {
		return nil
	}
	phishHost := strings.ToLower(stripPort(r.Host))
	origHost := phishHost
	if o, ok := e.hostMap[phishHost]; ok {
		origHost = o
	}
	for i := range e.intercepts {
		ci := &e.intercepts[i]
		if !ci.trigger.MatchesPath(r.URL.Path) || !ci.trigger.MatchesMethod(r.Method) {
			continue
		}
		if !ci.trigger.MatchesHost(origHost) && !ci.trigger.MatchesHost(phishHost) {
			continue
		}
		return ci
	}
	return nil
}

func (e *Engine) serveIntercept(w http.ResponseWriter, r *http.Request, ci *compiledIntercept) {
	if ci.redirect != "" {
		http.Redirect(w, r, ci.redirect, ci.status)
		return
	}
	if ci.body != nil {
		w.Header().Set("Content-Type", ci.ct)
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(ci.body)))
	}
	w.WriteHeader(ci.status)
	if ci.body != nil {
		w.Write(ci.body)
	}
}

var _ = regexp.MustCompile
