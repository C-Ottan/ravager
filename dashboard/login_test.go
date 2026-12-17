package dashboard

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ravager/proxy"
)

// newTestServer gives a Server with a real store so persistSettings can run,
// rooted in the test's working directory.
func newTestServer(t *testing.T) *Server {
	t.Helper()
	return &Server{
		store:    proxy.NewDataStore(t.TempDir(), nil),
		settings: &Settings{},
	}
}

// TestEnsureAuthGeneratesCredentials covers the promise the installer makes: a
// fresh install always ends up with a login, and the plaintext password is
// returned exactly once so it can be printed.
func TestEnsureAuthGeneratesCredentials(t *testing.T) {
	t.Chdir(t.TempDir())
	s := newTestServer(t)

	pass := s.ensureAuth()
	if len(pass) < 12 {
		t.Fatalf("generated password too short: %q", pass)
	}
	if s.settings.AdminPassHash == "" {
		t.Fatal("no bcrypt hash stored")
	}
	if len(s.settings.AdminUser) < 8 {
		t.Fatalf("admin user = %q, want a generated name", s.settings.AdminUser)
	}
	if s.settings.AdminUser == "admin" {
		t.Fatal("admin user is the guessable default")
	}
	if len(s.settings.SessionSecret) != 64 {
		t.Fatalf("session secret = %q, want 32 hex bytes", s.settings.SessionSecret)
	}
	if !s.checkPassword(s.settings.AdminUser, pass) {
		t.Fatal("generated password does not verify")
	}
	if s.checkPassword(s.settings.AdminUser, pass+"x") {
		t.Fatal("wrong password verified")
	}
	if s.checkPassword("root", pass) {
		t.Fatal("wrong user name verified")
	}

	// Second boot must not mint a new password.
	again := s.ensureAuth()
	if again != "" {
		t.Fatalf("second ensureAuth generated %q, want none", again)
	}
	if !s.checkPassword(s.settings.AdminUser, pass) {
		t.Fatal("password changed on second boot")
	}
}

// TestEnsureAuthHashesLegacyPassword checks that a settings.json written before
// the login page existed is upgraded in place instead of locking its owner out.
func TestEnsureAuthHashesLegacyPassword(t *testing.T) {
	t.Chdir(t.TempDir())
	s := newTestServer(t)
	s.settings.DashboardPass = "legacy-secret"

	if got := s.ensureAuth(); got != "" {
		t.Fatalf("generated %q, want no new password", got)
	}
	if s.settings.DashboardPass != "" {
		t.Fatal("plaintext password left in settings")
	}
	if !s.checkPassword(s.settings.AdminUser, "legacy-secret") {
		t.Fatal("legacy password no longer verifies")
	}
}

func TestSessionSignature(t *testing.T) {
	s := newTestServer(t)
	s.settings.SessionSecret = strings.Repeat("ab", 32)

	token := s.signSession("admin", time.Now().Add(time.Hour))
	if !s.validSession(token) {
		t.Fatal("freshly signed session rejected")
	}
	if s.validSession(token + "0") {
		t.Fatal("tampered signature accepted")
	}

	expired := s.signSession("admin", time.Now().Add(-time.Minute))
	if s.validSession(expired) {
		t.Fatal("expired session accepted")
	}

	// A cookie signed with a different key must not validate, which is what
	// makes rotating session_secret a global sign-out.
	other := newTestServer(t)
	other.settings.SessionSecret = strings.Repeat("cd", 32)
	if other.validSession(token) {
		t.Fatal("session signed with another key accepted")
	}
	if s.validSession("") {
		t.Fatal("empty session accepted")
	}
}

// TestAuthGate checks the boundary itself: pages redirect, API calls get 401,
// the login page and its assets stay reachable.
func TestAuthGate(t *testing.T) {
	s := newTestServer(t)
	s.settings.SessionSecret = strings.Repeat("ab", 32)
	s.settings.AdminPassHash = "$2a$10$notarealhash"

	hit := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		s.auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec
	}

	if got := hit("/").Code; got != http.StatusSeeOther {
		t.Fatalf("GET / = %d, want 303", got)
	}
	if got := hit("/api/overview").Code; got != http.StatusUnauthorized {
		t.Fatalf("GET /api/overview = %d, want 401", got)
	}
	for _, p := range []string{"/login", "/favicon.png", "/ravager-mark.png", "/ravager-logo.png", "/vendor/tailwind.js"} {
		if got := hit(p).Code; got != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", p, got)
		}
	}
}

func TestSafeNext(t *testing.T) {
	cases := map[string]string{
		"":                       "/",
		"/":                      "/",
		"/#/lures":               "/#/lures",
		"//evil.example":         "/",
		"https://evil.example/":  "/",
		"/login":                 "/",
		"/api/overview?range=7d": "/api/overview?range=7d",
	}
	for in, want := range cases {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestUsernameIsPoolGenerated checks the login name is always FirstLast from
// the two pools and never the guessable "admin" default.
func TestUsernameIsPoolGenerated(t *testing.T) {
	t.Chdir(t.TempDir())
	s := newTestServer(t)
	s.ensureAuth()

	if !isPoolUsername(s.settings.AdminUser) {
		t.Fatalf("admin user = %q, not a pool name", s.settings.AdminUser)
	}
	firsts, lasts := map[string]bool{}, map[string]bool{}
	for _, f := range usernameFirst {
		firsts[f] = true
	}
	for _, l := range usernameLast {
		lasts[l] = true
	}
	if len(firsts) != 40 || len(lasts) != 38 {
		t.Fatalf("pool sizes = %d/%d, want 40/38", len(firsts), len(lasts))
	}
	for i := 0; i < 200; i++ {
		name := randomUsername(0)
		if !isPoolUsername(name) {
			t.Fatalf("randomUsername = %q, not FirstLast from the pools", name)
		}
	}
}

// TestSettingsCannotChangeUsername checks the login name is not editable: a
// settings POST carrying admin_user is ignored and the stored name survives.
func TestSettingsCannotChangeUsername(t *testing.T) {
	t.Chdir(t.TempDir())
	s := newTestServer(t)
	pass := s.ensureAuth()
	before := s.settings.AdminUser

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(`{"admin_user":"NightOwl"}`))
	req.Header.Set("Content-Type", "application/json")
	s.handleSettingsPost(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("settings post = %d: %s", rec.Code, rec.Body.String())
	}
	if s.settings.AdminUser != before {
		t.Fatalf("admin user = %q, want unchanged %q", s.settings.AdminUser, before)
	}
	if !s.checkPassword(before, pass) {
		t.Fatal("original username no longer logs in")
	}
	if s.checkPassword("NightOwl", pass) {
		t.Fatal("settings POST changed the username")
	}
}

// TestEnsureAuthReplacesNonPoolUsername checks a hand-edited or legacy name
// (e.g. "admin") is replaced by a pool name on boot.
func TestEnsureAuthReplacesNonPoolUsername(t *testing.T) {
	t.Chdir(t.TempDir())
	s := newTestServer(t)
	s.settings.AdminUser = "admin"
	s.ensureAuth()
	if s.settings.AdminUser == "admin" || !isPoolUsername(s.settings.AdminUser) {
		t.Fatalf("admin user = %q, want a pool name", s.settings.AdminUser)
	}
}
