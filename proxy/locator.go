// ── proxy/locator.go ─────────────────────────────────────────
package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// resolve walks a locator against a request and returns the first value that
// satisfies both matchers. An empty result means nothing matched.
//
// body must be the already-read request body; it is passed in so a POST is
// not consumed twice.
func resolveLocator(l *Locator, r *http.Request, body []byte) string {
	scope := l.Scope
	if scope == "" {
		scope = "body"
	}
	switch scope {
	case "url_query":
		return firstMatch(l, queryPairs(r.URL.RawQuery))
	case "url_path":
		return firstMatch(l, pathPairs(r.URL.Path))
	case "headers":
		return firstMatch(l, headerPairs(r.Header))
	case "cookies":
		return firstMatch(l, cookiePairs(r))
	default:
		return resolveBody(l, r, body)
	}
}

// resolveBody parses the body per the locator's format.
func resolveBody(l *Locator, r *http.Request, body []byte) string {
	if body == nil {
		return ""
	}
	format := l.Format
	if format == "" {
		format = "form"
		if strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "json") {
			format = "json"
		}
	}
	switch format {
	case "json":
		var m map[string]any
		if json.Unmarshal(body, &m) != nil {
			return ""
		}
		if l.JSONPath != "" {
			if v, ok := jsonPath(m, l.JSONPath); ok {
				if l.ValueMatches(v) {
					return v
				}
			}
			return ""
		}
		pairs := make([][2]string, 0, len(m))
		for k, v := range m {
			if s, ok := v.(string); ok {
				pairs = append(pairs, [2]string{k, s})
			}
		}
		return firstMatch(l, pairs)
	case "raw":
		if l.reValue != nil {
			if m := l.reValue.FindStringSubmatch(string(body)); len(m) > 1 {
				return m[1]
			}
		}
		return string(body)
	default:
		return firstMatch(l, queryPairs(string(body)))
	}
}

// jsonPath walks dot-separated keys. Numeric segments index arrays.
func jsonPath(root map[string]any, path string) (string, bool) {
	var cur any = root
	for _, seg := range strings.Split(path, ".") {
		switch node := cur.(type) {
		case map[string]any:
			v, ok := node[seg]
			if !ok {
				return "", false
			}
			cur = v
		case []any:
			idx := 0
			for _, c := range seg {
				if c < '0' || c > '9' {
					return "", false
				}
				idx = idx*10 + int(c-'0')
			}
			if idx >= len(node) {
				return "", false
			}
			cur = node[idx]
		default:
			return "", false
		}
	}
	s, ok := cur.(string)
	return s, ok
}

// firstMatch returns the first value whose key and value both match.
func firstMatch(l *Locator, pairs [][2]string) string {
	for _, p := range pairs {
		if !l.KeyMatches(p[0]) {
			continue
		}
		if !l.ValueMatches(p[1]) {
			continue
		}
		if p[1] != "" {
			return p[1]
		}
	}
	return ""
}

func queryPairs(raw string) [][2]string {
	vals, err := url.ParseQuery(raw)
	if err != nil {
		return nil
	}
	out := make([][2]string, 0, len(vals))
	for k := range vals {
		out = append(out, [2]string{k, vals.Get(k)})
	}
	return out
}

// pathPairs exposes each path segment keyed by its index and by "path".
func pathPairs(p string) [][2]string {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	out := make([][2]string, 0, len(segs))
	for _, s := range segs {
		if s != "" {
			out = append(out, [2]string{"path", s})
		}
	}
	return out
}

func headerPairs(h http.Header) [][2]string {
	out := make([][2]string, 0, len(h))
	for k := range h {
		out = append(out, [2]string{k, h.Get(k)})
	}
	return out
}

func cookiePairs(r *http.Request) [][2]string {
	out := make([][2]string, 0, 8)
	for _, c := range r.Cookies() {
		out = append(out, [2]string{c.Name, c.Value})
	}
	return out
}

// readBody buffers a request body and restores it.
func readBody(r *http.Request) []byte {
	if r.Body == nil {
		return nil
	}
	data, err := io.ReadAll(r.Body)
	r.Body.Close()
	if err != nil {
		r.Body = io.NopCloser(bytes.NewReader(nil))
		return nil
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	return data
}
