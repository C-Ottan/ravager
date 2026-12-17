package dashboard

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"ravager/proxy"
)

// fakeTelegram stands in for api.telegram.org. It records every message body so
// the test can read the six digit code the way an operator reads it on a phone.
type fakeTelegram struct {
	mu   sync.Mutex
	msgs []string
	code int
}

func (f *fakeTelegram) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var payload struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(body, &payload)
		f.mu.Lock()
		f.msgs = append(f.msgs, payload.Text)
		f.code = http.StatusOK
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"result":{}}`))
	}))
	t.Cleanup(srv.Close)
	// telegramAPIBase reads this per call, so no rebuild of the client is needed.
	t.Setenv("RAVAGER_TELEGRAM_API", srv.URL)
	return srv
}

func (f *fakeTelegram) last(t *testing.T) string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.msgs) == 0 {
		t.Fatal("no telegram message was sent")
	}
	return f.msgs[len(f.msgs)-1]
}

var sixDigits = regexp.MustCompile(`\b(\d{6})\b`)

func newTFAServer(t *testing.T, twoFactor bool) *Server {
	t.Helper()
	t.Chdir(t.TempDir())
	s := &Server{
		store: proxy.NewDataStore(t.TempDir(), nil),
		settings: &Settings{
			AdminUser:     "admin",
			SessionSecret: strings.Repeat("ab", 32),
			TelegramToken: "123:test",
			TelegramChat:  "42",
			TwoFactor:     twoFactor,
		},
	}
	if err := s.SetPassword("correct-horse"); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	return s
}

func postJSON(t *testing.T, h http.HandlerFunc, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	h(rec, req)
	return rec
}

// TestTwoFactorLoginFlow walks the whole gate: password issues a challenge,
// nothing is handed to the browser yet, the code that arrives on Telegram
// completes it, a wrong code does not, and the challenge is single-use.
func TestTwoFactorLoginFlow(t *testing.T) {
	tg := &fakeTelegram{}
	tg.server(t)
	s := newTFAServer(t, true)

	rec := postJSON(t, s.handleLogin, `{"user":"admin","pass":"correct-horse"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("login = %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Set-Cookie"); got != "" {
		t.Fatalf("password step issued a session cookie before 2FA: %q", got)
	}
	var step struct {
		TwoFactor bool   `json:"two_factor"`
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &step); err != nil {
		t.Fatalf("decode: %v (body %s)", err, rec.Body.String())
	}
	if !step.TwoFactor || step.Challenge == "" {
		t.Fatalf("password step did not ask for a code: %s", rec.Body.String())
	}

	m := sixDigits.FindStringSubmatch(tg.last(t))
	if m == nil {
		t.Fatalf("no six digit code in telegram message: %q", tg.last(t))
	}
	if strings.Contains(tg.last(t), "correct-horse") {
		t.Fatal("telegram message leaked the password")
	}
	code := m[1]

	wrong := code + ""
	if wrong[5] == '9' {
		wrong = wrong[:5] + "8"
	} else {
		wrong = wrong[:5] + "9"
	}
	bad := postJSON(t, s.handleLoginTwoFactor, `{"challenge":"`+step.Challenge+`","code":"`+wrong+`"}`)
	if bad.Code != http.StatusUnauthorized {
		t.Fatalf("wrong code = %d, want 401: %s", bad.Code, bad.Body.String())
	}
	if got := bad.Header().Get("Set-Cookie"); got != "" {
		t.Fatal("wrong code issued a session")
	}

	good := postJSON(t, s.handleLoginTwoFactor, `{"challenge":"`+step.Challenge+`","code":"`+code+`"}`)
	if good.Code != http.StatusOK {
		t.Fatalf("right code = %d, want 200: %s", good.Code, good.Body.String())
	}
	cookie := good.Header().Get("Set-Cookie")
	if !strings.Contains(cookie, "ravager_session=") {
		t.Fatalf("no session cookie on success: %q", cookie)
	}
	token := cookie[strings.Index(cookie, "ravager_session=")+len("ravager_session="):]
	if i := strings.IndexAny(token, ";"); i >= 0 {
		token = token[:i]
	}
	if !s.validSession(token) {
		t.Fatal("issued session does not verify")
	}

	// The challenge must not be replayable.
	again := postJSON(t, s.handleLoginTwoFactor, `{"challenge":"`+step.Challenge+`","code":"`+code+`"}`)
	if again.Code == http.StatusOK {
		t.Fatal("challenge was accepted twice")
	}
}

// TestTwoFactorOffSkipsCode is the counter-case: with the switch off, a correct
// password is the whole sign-in and Telegram is never called.
func TestTwoFactorOffSkipsCode(t *testing.T) {
	tg := &fakeTelegram{}
	tg.server(t)
	s := newTFAServer(t, false)

	rec := postJSON(t, s.handleLogin, `{"user":"admin","pass":"correct-horse"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("login = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("Set-Cookie"), "ravager_session=") {
		t.Fatal("no session issued with 2FA off")
	}
	if len(tg.msgs) != 0 {
		t.Fatalf("telegram was called with 2FA off: %v", tg.msgs)
	}
}

// TestTwoFactorTelegramFailureBlocksSignIn: if the code cannot be delivered, the
// password must not be enough on its own.
func TestTwoFactorTelegramFailureBlocksSignIn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"description":"Bad Request: chat not found"}`))
	}))
	defer srv.Close()
	t.Setenv("RAVAGER_TELEGRAM_API", srv.URL)

	s := newTFAServer(t, true)
	rec := postJSON(t, s.handleLogin, `{"user":"admin","pass":"correct-horse"}`)
	if rec.Code == http.StatusOK {
		t.Fatalf("sign-in succeeded while the code could not be sent: %s", rec.Body.String())
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Fatal("session issued even though 2FA delivery failed")
	}
}

// TestTwoFactorWrongPasswordSendsNothing keeps the ordering honest: the code is
// only requested after the password verifies.
func TestTwoFactorWrongPasswordSendsNothing(t *testing.T) {
	tg := &fakeTelegram{}
	tg.server(t)
	s := newTFAServer(t, true)

	rec := postJSON(t, s.handleLogin, `{"user":"admin","pass":"nope"}`)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad password = %d, want 401", rec.Code)
	}
	if len(tg.msgs) != 0 {
		t.Fatalf("telegram was called before the password verified: %v", tg.msgs)
	}
}
