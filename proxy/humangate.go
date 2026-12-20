package proxy

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	evintls "ravager/tls"
)

// The human gate lives on a separate host (a static page the operator hosts
// anywhere). It asks for a click and a light proof-of-work, then posts the
// answer to /__hc on the phish host. The proxy verifies it, mints a one-time
// token bound to a fresh random path, and the gate redirects the visitor to
// that path. The phish host accepts the path only with the token, so a crawler
// that never ran the gate never reaches the landing page.
const (
	cookieHuman     = "ravager_hc"
	cookiePrefill   = "ravager_ev"
	humanPath       = "/__hc"
	humanTTL        = 12 * time.Hour
	humanZeros      = 3
	humanMaxCounter = 5_000_000
	gateTokenTTL    = 120 * time.Second
)

// gateOKCtxKey marks a request that arrived with a valid one-time gate token.
const gateOKCtxKey ctxKey = "ravager_gate_ok"

// humanSecret signs the challenge nonce and the clearance cookie. It is
// per-process: a restart invalidates old clearances and the visitor simply
// verifies once more.
var humanSecret = func() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		now := time.Now().UnixNano()
		for i := range b {
			b[i] = byte(now >> ((i % 8) * 8))
		}
	}
	return b
}()

func humanMAC(parts ...string) string {
	m := hmac.New(sha256.New, humanSecret)
	for _, p := range parts {
		m.Write([]byte(p))
		m.Write([]byte{0})
	}
	return hex.EncodeToString(m.Sum(nil))
}

func (e *Engine) humanCookieDomain() string {
	if e.domain == "" {
		return ""
	}
	return "." + e.domain
}

// humanPassed reports whether the request carries a valid clearance cookie.
func (e *Engine) humanPassed(r *http.Request) bool {
	c, err := r.Cookie(cookieHuman)
	if err != nil {
		return false
	}
	ts, sig, ok := strings.Cut(c.Value, ".")
	if !ok || ts == "" || sig == "" {
		return false
	}
	unix, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return false
	}
	if time.Since(time.Unix(unix, 0)) > humanTTL {
		return false
	}
	return hmac.Equal([]byte(sig), []byte(humanMAC("human", ts)))
}

func (e *Engine) setHumanCookie(w http.ResponseWriter) {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	http.SetCookie(w, &http.Cookie{
		Name:     cookieHuman,
		Value:    ts + "." + humanMAC("human", ts),
		Path:     "/",
		Domain:   e.humanCookieDomain(),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(humanTTL),
	})
}

// humanNonce mints a signed nonce. The signature means a bot cannot invent
// its own challenge and precompute the answer offline.
func humanNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		now := time.Now().UnixNano()
		for i := range b {
			b[i] = byte(now >> ((i % 8) * 8))
		}
	}
	n := hex.EncodeToString(b)
	return n + "." + humanMAC("nonce", n)
}

func humanNonceOK(nonce string) bool {
	n, sig, ok := strings.Cut(nonce, ".")
	if !ok || n == "" || sig == "" {
		return false
	}
	return hmac.Equal([]byte(sig), []byte(humanMAC("nonce", n)))
}

// humanProofOK reports whether counter is a valid answer for nonce: the
// SHA-256 of "nonce:counter" starts with humanZeros hex zeroes.
func humanProofOK(nonce string, counter uint64) bool {
	sum := sha256.Sum256([]byte(nonce + ":" + strconv.FormatUint(counter, 10)))
	return hex.EncodeToString(sum[:])[:humanZeros] == strings.Repeat("0", humanZeros)
}

// humanProof is the JSON the gate page posts back.
type humanProof struct {
	Lure    string      `json:"l"`
	Nonce   string      `json:"n"`
	Counter uint64      `json:"c"`
	Browser bgTelemetry `json:"t"`
}

// gateToken is one verified click: the lure it opens, the fresh path the
// visitor was sent to, and the moment it stops working. A token is single-use.
type gateToken struct {
	Lure string
	Path string
	Exp  time.Time
	Used bool
}

var (
	gateMu     sync.Mutex
	gateTokens = map[string]*gateToken{}
)

func pruneGateTokensLocked(now time.Time) {
	for k, t := range gateTokens {
		if t == nil || now.After(t.Exp) || t.Used {
			delete(gateTokens, k)
		}
	}
}

// mintGateToken creates a one-time token and a fresh random path for it. The
// path changes per click, so a shared email link never exposes the same entry
// path to every recipient.
func mintGateToken(lureID string) (token, path string) {
	tb := make([]byte, 16)
	rand.Read(tb)
	pb := make([]byte, 8)
	rand.Read(pb)
	token = hex.EncodeToString(tb)
	path = "/" + hex.EncodeToString(pb)
	now := time.Now()
	gateMu.Lock()
	pruneGateTokensLocked(now)
	gateTokens[token] = &gateToken{Lure: lureID, Path: path, Exp: now.Add(gateTokenTTL)}
	gateMu.Unlock()
	return token, path
}

// consumeGateToken validates a token against the path it was minted for and
// burns it. Returns the lure id on success.
func consumeGateToken(token, path string) string {
	if token == "" {
		return ""
	}
	now := time.Now()
	gateMu.Lock()
	defer gateMu.Unlock()
	t, ok := gateTokens[token]
	if !ok || t == nil || t.Used || now.After(t.Exp) || t.Path != path {
		return ""
	}
	t.Used = true
	return t.Lure
}

func gateCORS(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin == "" {
		origin = "*"
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Vary", "Origin")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
	w.Header().Set("Access-Control-Max-Age", "600")
}

// handleGateToken runs before botguard so a verified visitor is rescued from
// any earlier block. It serves /__hc (the gate page's endpoint), validates a
// _hc token on a lure request, and returns true when it has written a response.
func (e *Engine) handleGateToken(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path == humanPath {
		e.serveGateEndpoint(w, r)
		return true
	}
	if r.URL.Query().Get("_hc") == "" {
		return false
	}
	token := r.URL.Query().Get("_hc")
	lureID := consumeGateToken(token, r.URL.Path)
	if lureID == "" {
		e.serveSpoof(w, r)
		return true
	}
	// A click through the gate is the lure's hit: the visitor never touches
	// the lure path itself, so nothing else would count it.
	if e.lures != nil {
		e.lures.Hit(lureID)
	}
	Stats.Lure()
	fp := evintls.FingerprintFor(r.RemoteAddr)
	botguard.rescueHuman(fp)
	e.setHumanCookie(w)
	q := r.URL.Query()
	q.Del("_hc")
	// The gate page may carry the address the visitor typed into the RFQ
	// form. It rides as a short-lived cookie rather than a query param so the
	// upstream URL stays clean, and the landing page's injected script reads
	// it to fill the sign-in field for them.
	if email := strings.TrimSpace(q.Get("ev_e")); email != "" {
		q.Del("ev_e")
		http.SetCookie(w, &http.Cookie{
			Name:     cookiePrefill,
			Value:    url.QueryEscape(email),
			Path:     "/",
			Domain:   e.humanCookieDomain(),
			Secure:   true,
			HttpOnly: false,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   1800,
		})
	}
	r.URL.RawQuery = q.Encode()
	r.URL.Path = "/"
	r.URL.RawPath = ""
	*r = *r.WithContext(context.WithValue(r.Context(), gateOKCtxKey, true))
	return false
}

// serveGateEndpoint answers the gate page: GET hands out a signed nonce, POST
// verifies the proof and returns the one-time token plus the redirect URL.
func (e *Engine) serveGateEndpoint(w http.ResponseWriter, r *http.Request) {
	gateCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"n": humanNonce(), "d": humanZeros})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var p humanProof
	if json.Unmarshal(body, &p) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !humanNonceOK(p.Nonce) || p.Counter > humanMaxCounter || !humanProofOK(p.Nonce, p.Counter) {
		http.Error(w, "verification failed", http.StatusForbidden)
		return
	}
	lure := e.lures.Get(p.Lure)
	if lure == nil || !lure.Active(time.Now()) {
		http.Error(w, "unknown lure", http.StatusNotFound)
		return
	}
	fp := evintls.FingerprintFor(r.RemoteAddr)
	if telemetryIsBot(p.Browser) {
		botguard.observe(fp, clientIP(r), r.UserAgent(), "human-check", true)
		http.Error(w, "verification failed", http.StatusForbidden)
		return
	}
	botguard.markHuman(fp)
	token, path := mintGateToken(lure.ID)
	host := stripPort(r.Host)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"token": token,
		"url":   "https://" + host + path + "?_hc=" + token,
	})
}

// handleHumanGate blocks a gated lure path that arrives without a token. A
// lure with no gate keeps its plain path link, so old links still work.
func (e *Engine) handleHumanGate(w http.ResponseWriter, r *http.Request) bool {
	if e.humanPassed(r) || gateOK(r) {
		return false
	}
	if e.lures != nil {
		if l := e.lures.Match(e.phishlet, stripPort(r.Host), r.URL.Path, e.domain, e.landingSub); l != nil && l.Gate != "" {
			e.serveSpoof(w, r)
			return true
		}
	}
	return false
}

// gateOK reports whether the request carried a valid one-time gate token.
func gateOK(r *http.Request) bool {
	v, _ := r.Context().Value(gateOKCtxKey).(bool)
	return v
}
