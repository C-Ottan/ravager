// ── proxy/humangate.go ───────────────────────────────────────────────────
package proxy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	evintls "ravager/tls"
)

// The human gate stands in front of the proxy. A first-time visitor gets a
// small self-contained page that asks for a click and a light proof-of-work
// before the phishlet is proxied at all. Crawlers that fetch a link and never
// run JavaScript (or run it without a real browser) never reach the landing
// page, so they never collect Microsoft's pre-auth cookies and never show up
// as an identity-less "visitor" in the dashboard.
const (
	cookieHuman     = "ravager_hc"
	humanPath       = "/__hc"
	humanTTL        = 12 * time.Hour
	humanZeros      = 3
	humanMaxCounter = 5_000_000
)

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

// humanProof is the JSON the challenge page posts back.
type humanProof struct {
	Nonce   string      `json:"n"`
	Counter uint64      `json:"c"`
	Browser bgTelemetry `json:"t"`
}

// handleHumanGate serves the challenge page or the proof endpoint, and returns
// true when it handled the request. Anything that has not passed the gate is
// never proxied: document loads get the challenge, everything else gets 404.
func (e *Engine) handleHumanGate(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path == humanPath {
		e.serveHumanProof(w, r)
		return true
	}
	if e.humanPassed(r) {
		return false
	}
	if r.Method == http.MethodGet && isDocumentNav(r) {
		e.serveHumanChallenge(w, r)
		return true
	}
	http.NotFound(w, r)
	return true
}

// serveHumanProof verifies the click proof and issues the clearance cookie.
func (e *Engine) serveHumanProof(w http.ResponseWriter, r *http.Request) {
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
	fp := evintls.FingerprintFor(r.RemoteAddr)
	if telemetryIsBot(p.Browser) {
		botguard.observe(fp, clientIP(r), r.UserAgent(), "human-check", true)
		http.Error(w, "verification failed", http.StatusForbidden)
		return
	}
	botguard.markHuman(fp)
	e.setHumanCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

// serveHumanChallenge writes the self-contained verification page. It has no
// external assets: the only request a crawler gets back is this HTML.
func (e *Engine) serveHumanChallenge(w http.ResponseWriter, r *http.Request) {
	nonce := humanNonce()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(http.StatusOK)
	io.WriteString(w, humanChallengePage(nonce))
}

// humanChallengePage builds the verification page for one signed nonce.
func humanChallengePage(nonce string) string {
	return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Security check</title>
<style>
  :root{color-scheme:dark}
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
    background:#0b0b10;color:#e5e7eb;font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
  .card{width:100%;max-width:400px;margin:24px;padding:32px 28px;border-radius:16px;
    background:#13131a;border:1px solid #262633;box-shadow:0 24px 80px rgba(0,0,0,.55);text-align:center}
  .mark{width:52px;height:52px;margin:0 auto 20px;border-radius:14px;display:flex;align-items:center;
    justify-content:center;background:#1b1b25;border:1px solid #2c2c3a}
  h1{font-size:17px;margin:0 0 8px;font-weight:650}
  p{margin:0 0 24px;color:#9ca3af;font-size:12.5px}
  button{width:100%;height:46px;border:0;border-radius:10px;background:#e11d33;color:#fff;
    font-size:13.5px;font-weight:700;letter-spacing:.02em;cursor:pointer;transition:background .15s}
  button:hover{background:#c4172b}
  button:disabled{opacity:.6;cursor:default}
  .spin{display:inline-block;width:14px;height:14px;margin-right:8px;vertical-align:-2px;
    border:2px solid rgba(255,255,255,.35);border-top-color:#fff;border-radius:50%;
    animation:sp .7s linear infinite}
  @keyframes sp{to{transform:rotate(360deg)}}
  .err{display:none;margin-top:14px;color:#fca5a5;font-size:12px}
  .foot{margin-top:22px;color:#4b5563;font-size:11px}
</style></head><body>
<div class="card">
  <div class="mark"><svg width="24" height="24" viewBox="0 0 24 24" fill="none"
    stroke="#e5e7eb" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
    <path d="M12 2 4 5.5v6.2c0 5.2 3.4 10 8 11.3 4.6-1.3 8-6.1 8-11.3V5.5L12 2Z"/>
    <path d="m9 12 2 2 4-4"/></svg></div>
  <h1>Verify you are human</h1>
  <p>This one-time check keeps automated traffic away from this page.</p>
  <button id="go" type="button">I am human — continue</button>
  <div class="err" id="err">The check did not finish. Reload the page and try again.</div>
  <div class="foot">Protected by a lightweight browser check.</div>
</div>
<script>
(function(){
  var N=` + "`" + nonce + "`" + `,D=` + strconv.Itoa(humanZeros) + `;
  var go=document.getElementById('go'),err=document.getElementById('err');
  function hex(b){var s='';for(var i=0;i<b.length;i++){s+=('0'+b[i].toString(16)).slice(-2);}return s;}
  async function solve(){
    var t={w:navigator.webdriver===true,p:navigator.plugins?navigator.plugins.length:0,
      l:navigator.languages?navigator.languages.length:0,c:!!window.chrome,
      t:navigator.maxTouchPoints||0,s:screen.width+'x'+screen.height,
      tz:(Intl.DateTimeFormat().resolvedOptions().timeZone||'')};
    var enc=new TextEncoder(),c=0,zero='00000000'.slice(0,D);
    while(true){
      var d=await crypto.subtle.digest('SHA-256',enc.encode(N+':'+c));
      if(hex(new Uint8Array(d)).slice(0,D)===zero)break;
      c++;
    }
    var res=await fetch('` + humanPath + `',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({n:N,c:c,t:t})});
    if(!res.ok)throw new Error('rejected');
    location.reload();
  }
  go.addEventListener('click',function(){
    go.disabled=true;go.innerHTML='<span class="spin"></span>Verifying…';
    solve().catch(function(){go.disabled=false;go.textContent='I am human — continue';
      err.style.display='block';});
  });
})();
</script>
</body></html>`
}
