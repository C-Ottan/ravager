package dashboard

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ravager/proxy"
)

// scriptedInput answers one line per Read call. The wizard asks its questions in
// a fixed order, and one of the answers (the two-factor code) does not exist
// until the wizard itself sends it, so each step is a function rather than a
// string.
type scriptedInput struct {
	steps []func() string
	next  int
}

func (r *scriptedInput) Read(p []byte) (int, error) {
	if r.next >= len(r.steps) {
		return 0, io.EOF
	}
	line := r.steps[r.next]() + "\n"
	r.next++
	return copy(p, line), nil
}

// newWizardServer builds a Server with a real campaign, a real phishlet file and
// a real lure store, rooted in a temp directory, which is what RunSetup writes
// into.
func newWizardServer(t *testing.T) (*Server, *fakeTelegram) {
	t.Helper()
	dir := t.TempDir()

	src, err := os.ReadFile(filepath.Join("..", "phishlets", "o365-unified.json"))
	if err != nil {
		t.Fatalf("read phishlet fixture: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "phishlets"), 0o755); err != nil {
		t.Fatalf("mkdir phishlets: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "phishlets", "o365-unified.json"), src, 0o644); err != nil {
		t.Fatalf("write phishlet fixture: %v", err)
	}

	campaigns := proxy.NewCampaignStore(filepath.Join(dir, "campaigns.json"))
	campaigns.SetDir(filepath.Join(dir, "phishlets"))
	if err := campaigns.Put(proxy.Campaign{Phishlet: "o365-unified", Domain: "test.local", Enabled: true}); err != nil {
		t.Fatalf("seed campaign: %v", err)
	}
	lures := proxy.NewLureStore(dir)
	store := proxy.NewDataStore(dir, nil)
	mgr := proxy.NewManager(store, lures, campaigns)
	if err := mgr.Build(); err != nil {
		t.Fatalf("build manager: %v", err)
	}

	// settings.json is written relative to the working directory.
	t.Chdir(dir)

	s := &Server{
		store:    store,
		mgr:      mgr,
		lures:    lures,
		settings: &Settings{AdminUser: "admin", SessionSecret: strings.Repeat("ab", 32)},
		ui:       nil,
	}
	s.generatedPass = s.ensureAuth()
	tg := &fakeTelegram{}
	tg.server(t)
	return s, tg
}

// TestWizardEnrolsTwoFactor is the full first-run path with the second factor
// armed: domain, default landing, Telegram test, arm 2FA, then the wizard sends
// a code and will not finish until the operator types it back.
func TestWizardEnrolsTwoFactor(t *testing.T) {
	s, tg := newWizardServer(t)

	in := &scriptedInput{steps: []func() string{
		func() string { return "2" },                              // mode: VPS
		func() string { return "wizard-test.example" },            // domain
		func() string { return "" },                               // cloudflare token (skip)
		func() string { return "" },                               // dashboard domain: same
		func() string { return "" },                               // landing: default
		func() string { return "123456:bot-token" },               // telegram token
		func() string { return "42" },                             // chat id
		func() string { return "y" },                              // arm two-factor
		func() string { return sixDigits.FindString(tg.last(t)) }, // the code
	}}
	var out bytes.Buffer

	if err := s.RunSetup(in, &out, "o365-unified", "https://wizard-test.example:8443", "", "vps"); err != nil {
		t.Fatalf("RunSetup: %v\n%s", err, out.String())
	}
	text := out.String()

	if !s.settings.TwoFactor {
		t.Fatalf("two-factor did not turn on\n%s", text)
	}
	if s.settings.TelegramToken != "123456:bot-token" || s.settings.TelegramChat != "42" {
		t.Fatalf("telegram not stored: %+v", s.settings)
	}
	if !s.settings.SetupComplete {
		t.Fatal("setup_complete not set")
	}

	if c, ok := s.mgr.Campaigns().Get("o365-unified"); !ok || c.Domain != "wizard-test.example" {
		t.Fatalf("campaign not retargeted: %+v (ok=%v)", c, ok)
	}
	if n := len(s.lures.List()); n < 3 {
		t.Fatalf("only %d lures created, want at least 3", n)
	}
	if p := s.phishletFor("o365-unified"); p == nil || p.RedirectIsDefault != true {
		t.Fatalf("landing was not left at the default: %+v", p)
	}

	for _, want := range []string{
		"Test message sent.",
		"Two-factor  on",
		"Telegram    on",
		"Landing     default",
		"READY",
		"wizard-test.example",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("wizard output is missing %q", want)
		}
	}
	if strings.Contains(text, "Wrong code") {
		t.Error("the code was rejected even though it came from the bot")
	}

	// The password is minted, printed once, and only its hash is stored.
	if !strings.Contains(text, "Password    ") {
		t.Error("wizard did not print a generated password")
	}
	if s.settings.AdminPassHash == "" {
		t.Error("no bcrypt hash stored")
	}
	if s.settings.DashboardPass != "" {
		t.Error("plaintext password left in settings")
	}
}

// TestWizardRejectsWrongTwoFactorCode: three wrong answers must leave the factor
// off rather than trusting the password alone.
func TestWizardRejectsWrongTwoFactorCode(t *testing.T) {
	s, _ := newWizardServer(t)

	wrong := func() string { return "000000" }
	in := &scriptedInput{steps: []func() string{
		func() string { return "2" },
		func() string { return "wizard-test.example" },
		func() string { return "" }, // cloudflare token (skip)
		func() string { return "" },
		func() string { return "" },
		func() string { return "123456:bot-token" },
		func() string { return "42" },
		func() string { return "y" },
		wrong, wrong, wrong,
	}}
	var out bytes.Buffer

	if err := s.RunSetup(in, &out, "o365-unified", "https://wizard-test.example:8443", "", "vps"); err != nil {
		t.Fatalf("RunSetup: %v\n%s", err, out.String())
	}
	if s.settings.TwoFactor {
		t.Fatalf("two-factor turned on after three wrong codes\n%s", out.String())
	}
	if !strings.Contains(out.String(), "two-factor stays off") {
		t.Errorf("wizard did not say it gave up\n%s", out.String())
	}
}

// TestWizardSurvivesTelegramRejection: if the bot token is bad the wizard must
// keep going with alerts off instead of dying mid-install.
func TestWizardSurvivesTelegramRejection(t *testing.T) {
	s, _ := newWizardServer(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"description":"Bad Request: chat not found"}`))
	}))
	defer srv.Close()
	t.Setenv("RAVAGER_TELEGRAM_API", srv.URL)

	in := &scriptedInput{steps: []func() string{
		func() string { return "2" },
		func() string { return "wizard-test.example" },
		func() string { return "" }, // cloudflare token (skip)
		func() string { return "" },
		func() string { return "" },
		func() string { return "999:bad-token" },
		func() string { return "42" },
	}}
	var out bytes.Buffer

	if err := s.RunSetup(in, &out, "o365-unified", "https://wizard-test.example:8443", "", "vps"); err != nil {
		t.Fatalf("RunSetup died on a bad bot token: %v\n%s", err, out.String())
	}
	if s.settings.TwoFactor {
		t.Fatal("two-factor turned on without a working bot")
	}
	if s.settings.TelegramToken != "" || s.settings.TelegramChat != "" {
		t.Fatalf("rejected token was stored: %+v", s.settings)
	}
	if !strings.Contains(out.String(), "Telegram rejected that") {
		t.Errorf("wizard did not report the rejection\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Telegram    off") {
		t.Errorf("summary does not show alerts off\n%s", out.String())
	}
}
