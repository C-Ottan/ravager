// ── dashboard/login.go ───────────────────────────────────────
package dashboard

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"ravager/proxy"
)

const (
	sessionCookieName = "ravager_session"
	sessionTTL        = 12 * time.Hour
	loginPath         = "/login"

	// challengeTTL bounds the gap between a correct password and a correct
	// one-time code. Long enough for a slow phone, short enough that a
	// discarded challenge is noise rather than a standing key.
	challengeTTL = 5 * time.Minute
)

// passwordAlphabet drops characters that are read aloud wrongly (0/O, 1/l/I),
// because the generated password is meant to be copied off the terminal once.
const passwordAlphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*-_=+"

type challenge struct {
	user    string
	expires time.Time
}

// ensureAuth seals the dashboard behind a login before the first request is
// served. It fills in whatever a fresh install is missing — a session signing
// key, an admin name, and a bcrypt hash — and returns the plaintext password
// when it generated one, so the caller can print it once.
func (s *Server) ensureAuth() string {
	generated := ""
	changed := false

	if s.settings.SessionSecret == "" {
		s.settings.SessionSecret = randomHex(32)
		changed = true
	}
	if strings.TrimSpace(s.settings.AdminUser) == "" {
		s.settings.AdminUser = randomUsername(10)
		changed = true
	}
	s.settings.AdminUser = strings.TrimSpace(s.settings.AdminUser)

	if s.settings.AdminPassHash == "" {
		switch {
		case s.settings.DashboardPass != "":
			// An existing settings.json from before the login page carries the
			// password in the clear. Hash it and drop the plaintext.
			if h, err := bcrypt.GenerateFromPassword([]byte(s.settings.DashboardPass), bcrypt.DefaultCost); err == nil {
				s.settings.AdminPassHash = string(h)
				s.settings.DashboardPass = ""
				changed = true
			}
		default:
			generated = randomPassword(18)
			if h, err := bcrypt.GenerateFromPassword([]byte(generated), bcrypt.DefaultCost); err == nil {
				s.settings.AdminPassHash = string(h)
				changed = true
			}
		}
	}

	if changed {
		if err := s.persistSettings(); err != nil {
			log.Printf("[RAVAGER] could not persist credentials: %v", err)
		}
	}
	return generated
}

// SetupPassword returns the password minted during this boot, or empty when the
// install already carried one. Only the start-up summary reads it.
func (s *Server) SetupPassword() string { return s.generatedPass }

// AdminName is the login name the wizard prints alongside the password.
func (s *Server) AdminName() string {
	if s.settings.AdminUser == "" {
		return "admin"
	}
	return s.settings.AdminUser
}

// SetPassword stores a new password for the dashboard login.
func (s *Server) SetPassword(pass string) error {
	h, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	s.settings.AdminPassHash = string(h)
	s.settings.DashboardPass = ""
	// Rotate the session signing key so every cookie issued under the old
	// password stops verifying. A password change has to end the sessions that
	// password opened, or the old login stays live until the cookie expires.
	s.settings.SessionSecret = randomHex(32)
	return s.persistSettings()
}

// ResetPassword mints a fresh password, stores its hash, and returns the
// plaintext so the caller can print it once. Used by the -reset-pass flag when
// the operator has lost the password printed at first run.
func (s *Server) ResetPassword() (string, error) {
	pass := randomPassword(18)
	if err := s.SetPassword(pass); err != nil {
		return "", err
	}
	return pass, nil
}

// ── sessions ─────────────────────────────────────────────────

func (s *Server) signSession(user string, exp time.Time) string {
	payload := fmt.Sprintf("%s\x00%d", user, exp.Unix())
	mac := hmac.New(sha256.New, []byte(s.settings.SessionSecret))
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." +
		base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// validSession reports whether v carries a signature this server issued and has
// not expired yet.
func (s *Server) validSession(v string) bool {
	if v == "" || s.settings.SessionSecret == "" {
		return false
	}
	raw, sig, ok := strings.Cut(v, ".")
	if !ok {
		return false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return false
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(s.settings.SessionSecret))
	mac.Write(payloadBytes)
	if !hmac.Equal(sigBytes, mac.Sum(nil)) {
		return false
	}
	user, expText, ok := strings.Cut(string(payloadBytes), "\x00")
	if !ok || user == "" {
		return false
	}
	var exp int64
	if _, err := fmt.Sscanf(expText, "%d", &exp); err != nil {
		return false
	}
	return time.Now().Unix() < exp
}

func (s *Server) sessionUser(r *http.Request) string {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return ""
	}
	if !s.validSession(c.Value) {
		return ""
	}
	raw, _, _ := strings.Cut(c.Value, ".")
	payloadBytes, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return ""
	}
	user, _, _ := strings.Cut(string(payloadBytes), "\x00")
	return user
}

func (s *Server) setSession(w http.ResponseWriter, r *http.Request, user string) {
	exp := time.Now().Add(sessionTTL)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    s.signSession(user, exp),
		Path:     "/",
		Expires:  exp,
		MaxAge:   int(sessionTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isTLS(r),
	})
}

func isTLS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if p := r.Header.Get("X-Forwarded-Proto"); p != "" {
		return strings.EqualFold(strings.TrimSpace(strings.Split(p, ",")[0]), "https")
	}
	return false
}

// ── credentials ──────────────────────────────────────────────

func (s *Server) checkPassword(user, pass string) bool {
	want := s.settings.AdminUser
	if want == "" {
		want = "admin"
	}
	got := strings.ToLower(strings.TrimSpace(user))
	have := strings.ToLower(strings.TrimSpace(want))
	userOK := subtle.ConstantTimeCompare([]byte(got), []byte(have)) == 1
	if !userOK && len(got) >= 6 && strings.HasPrefix(have, got) {
		// The generated name is copied off a terminal; a dropped last character
		// should not lock the operator out when the password is right.
		userOK = true
	}
	if !userOK {
		// Still burn a comparison so a wrong user name costs the same as a
		// wrong password.
		bcrypt.CompareHashAndPassword([]byte(s.settings.AdminPassHash), []byte(pass))
		return false
	}
	if s.settings.AdminPassHash != "" {
		return bcrypt.CompareHashAndPassword([]byte(s.settings.AdminPassHash), []byte(pass)) == nil
	}
	if s.settings.DashboardPass != "" {
		return subtle.ConstantTimeCompare([]byte(pass), []byte(s.settings.DashboardPass)) == 1
	}
	return false
}

func randomPassword(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("ravager-%d", time.Now().UnixNano())
	}
	out := make([]byte, n)
	for i, b := range buf {
		out[i] = passwordAlphabet[int(b)%len(passwordAlphabet)]
	}
	return string(out)
}

// usernameAlphabet avoids characters that read badly aloud (0/O, 1/l/I) since
// the generated name is copied off the terminal once.
const usernameAlphabet = "abcdefghijkmnopqrstuvwxyz23456789"

// randomUsername mints the dashboard login name. A fresh install never ships a
// guessable default like "admin".
func randomUsername(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("ravager%d", time.Now().UnixNano())
	}
	out := make([]byte, n)
	for i, b := range buf {
		out[i] = usernameAlphabet[int(b)%len(usernameAlphabet)]
	}
	return string(out)
}

func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return hex.EncodeToString([]byte(fmt.Sprintf("%d", time.Now().UnixNano())))
	}
	return hex.EncodeToString(buf)
}

// ── login gate ───────────────────────────────────────────────

// openPath lists the handful of paths that must answer without a session: the
// login page itself, the assets it draws, and the login handlers.
func openPath(p string) bool {
	switch p {
	case loginPath, "/logout", "/api/login", "/api/login/2fa",
		"/favicon.png", "/ravager-mark.png", "/ravager-logo.png", "/ravager.png", "/ravager-brand.png":
		return true
	}
	return strings.HasPrefix(p, "/vendor/")
}

func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if openPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		if s.sessionUser(r) != "" {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"error":"unauthorized"}`)
			return
		}
		next := r.URL.RequestURI()
		http.Redirect(w, r, loginPath+"?next="+url.QueryEscape(next), http.StatusSeeOther)
	})
}

// handleLoginPage serves the sign-in screen. An already-signed-in visitor is
// bounced straight through so a bookmark never lands on a stale form.
func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if s.sessionUser(r) != "" {
		http.Redirect(w, r, safeNext(r.URL.Query().Get("next")), http.StatusSeeOther)
		return
	}
	data, err := fs.ReadFile(s.ui, "login.html")
	if err != nil {
		http.Error(w, "login page missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(data)
}

// handleLogin checks a password and, when two-factor is armed, mails a one-time
// code to the operator's Telegram chat instead of handing out a session yet.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		User string `json:"user"`
		Pass string `json:"pass"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if !s.checkPassword(req.User, req.Pass) {
		log.Printf("[RAVAGER] failed login for %q from %s", req.User, r.RemoteAddr)
		time.Sleep(600 * time.Millisecond)
		writeJSONError(w, "wrong user name or password", http.StatusUnauthorized)
		return
	}
	if s.settings.TwoFactor {
		if s.settings.TelegramToken == "" || s.settings.TelegramChat == "" {
			log.Printf("[RAVAGER] two-factor is on but Telegram is not configured, allowing password-only login")
		} else {
			token, err := s.startChallenge(req.User)
			if err != nil {
				writeJSONError(w, "telegram: "+err.Error(), http.StatusBadGateway)
				return
			}
			writeJSON(w, map[string]any{"two_factor": true, "challenge": token})
			return
		}
	}
	s.setSession(w, r, req.User)
	writeJSON(w, map[string]any{"ok": true, "user": req.User})
}

// startChallenge sends a six digit code and remembers it against a random
// token that the browser echoes back with the code.
func (s *Server) startChallenge(user string) (string, error) {
	code := randomCode()
	tg := proxy.NewTelegramClient(s.settings.TelegramToken, s.settings.TelegramChat)
	if tg == nil {
		return "", fmt.Errorf("telegram not configured")
	}
	msg := fmt.Sprintf("<b>RAVAGER</b> sign-in\n\nCode: <b>%s</b>\nExpires in 5 minutes.", code)
	if err := tg.SendText(msg); err != nil {
		return "", err
	}
	token := randomHex(16)
	s.tfaMu.Lock()
	if s.challenges == nil {
		s.challenges = make(map[string]challenge)
	}
	now := time.Now()
	for k, c := range s.challenges {
		if now.After(c.expires) {
			delete(s.challenges, k)
		}
	}
	s.challenges[token] = challenge{user: user, expires: now.Add(challengeTTL)}
	s.challengeCode = code
	s.challengeExp = now.Add(challengeTTL)
	s.tfaMu.Unlock()
	return token, nil
}

func (s *Server) handleLoginTwoFactor(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge string `json:"challenge"`
		Code      string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	s.tfaMu.Lock()
	c, ok := s.challenges[req.Challenge]
	code, codeExp := s.challengeCode, s.challengeExp
	s.tfaMu.Unlock()

	if !ok || time.Now().After(c.expires) {
		writeJSONError(w, "code expired, sign in again", http.StatusBadRequest)
		return
	}
	if time.Now().After(codeExp) || strings.TrimSpace(req.Code) != code {
		writeJSONError(w, "wrong code", http.StatusUnauthorized)
		return
	}
	s.tfaMu.Lock()
	delete(s.challenges, req.Challenge)
	s.challengeCode, s.challengeExp = "", time.Time{}
	s.tfaMu.Unlock()

	s.setSession(w, r, c.user)
	writeJSON(w, map[string]any{"ok": true, "user": c.user})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isTLS(r),
	})
	if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSON(w, map[string]any{"ok": true})
		return
	}
	http.Redirect(w, r, loginPath, http.StatusSeeOther)
}

// handleSession tells the UI who it is signed in as, so the header can show a
// name that is not hard-coded.
func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	user := s.sessionUser(r)
	if user == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"error":"unauthorized"}`)
		return
	}
	writeJSON(w, map[string]any{"user": user, "two_factor": s.settings.TwoFactor})
}

// safeNext keeps an attacker-supplied redirect on this host.
func safeNext(next string) string {
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return "/"
	}
	if path.Clean(next) == loginPath {
		return "/"
	}
	return next
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, msg string, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
