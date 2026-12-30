package proxy

import (
	"strings"
	"testing"
	"time"
)

func TestBotStoreBehaviouralAutoBlock(t *testing.T) {
	s := &botStore{records: map[string]*botRecord{}}
	// A fingerprint that is not proven human is blocked once it walks too many
	// distinct paths.
	for i := 0; i < autoPathLimit; i++ {
		s.observe("fp", "1.2.3.4", "Mozilla/5.0 Chrome/120", "", false)
		s.recordPath("fp", "/p"+string(rune('a'+i)))
	}
	r := s.records["fp"]
	if !r.Blocked || !r.Auto || r.Reason != "many-paths" {
		t.Fatalf("expected many-paths auto-block, got %+v", r)
	}

	// A human fingerprint is never auto-blocked by behaviour.
	s.markHuman("human")
	for i := 0; i < autoHitLimit+5; i++ {
		s.observe("human", "1.2.3.4", "Mozilla/5.0 Chrome/120", "", false)
		s.recordPath("human", "/p"+string(rune('a'+i%20)))
	}
	if s.isBlocked("human") {
		t.Fatal("human fingerprint must not be auto-blocked")
	}
}

func TestBotStoreDatacenterBlock(t *testing.T) {
	s := &botStore{records: map[string]*botRecord{}}
	s.observe("dc", "5.6.7.8", "Mozilla/5.0 Chrome/120", "", false)
	// Cloudflare stays on the three-hit rule: a real victim can egress there.
	s.recordGeo("dc", "Cloudflare, Inc.", "US")
	for i := 0; i < 3; i++ {
		s.observe("dc", "5.6.7.8", "Mozilla/5.0 Chrome/120", "", false)
	}
	r := s.records["dc"]
	if !r.Blocked || r.Reason != "datacenter" {
		t.Fatalf("expected datacenter auto-block, got %+v", r)
	}
	if !isDatacenterISP("Hetzner Online GmbH") || isDatacenterISP("Comcast Cable") {
		t.Fatal("datacenter ISP detection wrong")
	}
}

func TestBotStoreHostingBlocksAfterSecondHit(t *testing.T) {
	s := &botStore{records: map[string]*botRecord{}}
	s.observe("h", "5.6.7.8", "Mozilla/5.0 Chrome/120", "", false)
	s.recordGeo("h", "DigitalOcean, LLC", "US")
	r := s.records["h"]
	// A scanner that loads the site once should get a coherent first look, not
	// the decoy; the hosting-ISP block lands on the second sighting.
	if r.Blocked {
		t.Fatalf("hosting ISP blocked on first hit: %+v", r)
	}
	s.observe("h", "5.6.7.8", "Mozilla/5.0 Chrome/120", "", false)
	if !r.Blocked || !r.Auto || r.Reason != "hosting" {
		t.Fatalf("expected hosting block on second hit, got %+v", r)
	}
	if !isHostingISP("DigitalOcean, LLC") || isHostingISP("Cloudflare, Inc.") || isHostingISP("Comcast Cable") {
		t.Fatal("hosting ISP classification wrong")
	}
}

func TestBotStoreAfterLureSignal(t *testing.T) {
	s := &botStore{records: map[string]*botRecord{}}
	s.observe("b", "1.2.3.4", "curl/8", "user-agent", true)
	s.noteLureHit("b")
	if !s.records["b"].AfterLure {
		t.Fatal("blocked fingerprint that hit a lure should be marked after-lure")
	}
}

func TestBotStorePruneKeepsBlocked(t *testing.T) {
	s := &botStore{records: map[string]*botRecord{}}
	old := time.Now().Add(-10 * 24 * time.Hour)
	s.records["stale"] = &botRecord{Hash: "stale", LastSeen: old}
	s.records["human"] = &botRecord{Hash: "human", Human: true, LastSeen: old}
	s.records["blocked"] = &botRecord{Hash: "blocked", Blocked: true, LastSeen: old}
	s.pruneLocked(time.Now())
	if _, ok := s.records["stale"]; ok {
		t.Fatal("stale observed record should be pruned")
	}
	if _, ok := s.records["human"]; !ok {
		t.Fatal("human record within 30 days should be kept")
	}
	if _, ok := s.records["blocked"]; !ok {
		t.Fatal("blocked record is the blocklist and must be kept")
	}
}

func TestBotStoreRecordTelemetry(t *testing.T) {
	s := &botStore{records: map[string]*botRecord{}}
	s.observe("fp", "1.2.3.4", "Mozilla/5.0 Chrome/120", "", false)
	s.recordTelemetry("fp", bgTelemetry{Plugins: 3, Langs: 2, Screen: "1920x1080", Timezone: "Europe/Amsterdam"})
	r := s.records["fp"]
	if r.Plugins != 3 || r.Langs != 2 || r.Timezone != "Europe/Amsterdam" {
		t.Fatalf("telemetry not stored: %+v", r)
	}
}

func TestFmtCaptureSections(t *testing.T) {
	v := &Victim{
		Username: "alice@example.com", Password: "hunter2", IP: "203.0.113.5:443",
		City: "Amsterdam", Country: "Netherlands", ISP: "KPN", Phishlet: "o365",
	}
	msg := FmtCapture(v)
	for _, want := range []string{"IDENTITY", "NETWORK", "SESSION", "alice@example.com", "203.0.113.5", "Amsterdam", "KPN"} {
		if !strings.Contains(msg, want) {
			t.Errorf("capture message missing %q:\n%s", want, msg)
		}
	}
}

func TestFmtDailyReportCleanAndErrors(t *testing.T) {
	msg := FmtDailyReport(DailyReport{
		Host: "vps", Service: "active", Health: "healthy",
		Requests: 100, Passed: 40, Errors: 2, PassRate: 40, ErrorRate: 2,
		Victims: 3, BotTotal: 9, BotBlocked: 4, BotAuto: 3, BotHuman: 2,
	})
	for _, want := range []string{"DAILY REPORT", "TRAFFIC", "CAPTURES", "SYSTEM", "ERROR LOG", "clean"} {
		if !strings.Contains(msg, want) {
			t.Errorf("daily report missing %q:\n%s", want, msg)
		}
	}
	msg2 := FmtDailyReport(DailyReport{Host: "vps", ErrorLines: []string{"2026/12/17 error: boom"}})
	if !strings.Contains(msg2, "error: boom") || !strings.Contains(msg2, "attached") {
		t.Errorf("daily report did not include error lines:\n%s", msg2)
	}
}

func TestFmtDomainFlaggedAndRecovered(t *testing.T) {
	alert := DomainAlert{Domain: "phish.example", Categories: []string{"phishing / deceptive site"}, Checked: time.Unix(1700000000, 0).UTC()}
	msg := FmtDomainFlagged(alert)
	for _, want := range []string{"DOMAIN FLAGGED", "phish.example", "phishing / deceptive site"} {
		if !strings.Contains(msg, want) {
			t.Errorf("flagged message missing %q:\n%s", want, msg)
		}
	}
	clear := FmtDomainRecovered(alert)
	if !strings.Contains(clear, "DOMAIN CLEARED") || !strings.Contains(clear, "phish.example") {
		t.Errorf("recovered message wrong:\n%s", clear)
	}
}
