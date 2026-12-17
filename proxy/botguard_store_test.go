package proxy

import (
	"testing"
	"time"
)

func TestBotStoreAutoBlockAndHuman(t *testing.T) {
	s := &botStore{records: map[string]*botRecord{}}
	s.observe("fp1", "1.2.3.4", "curl/8.4.0", "user-agent", true)
	if !s.isBlocked("fp1") {
		t.Fatal("bot UA should auto-block the fingerprint")
	}
	r := s.records["fp1"]
	if !r.Auto || !r.Blocked {
		t.Fatalf("expected auto+blocked, got %+v", r)
	}

	// A fingerprint that passed telemetry is never auto-blocked.
	s.markHuman("fp2")
	s.observe("fp2", "1.2.3.4", "curl/8.4.0", "user-agent", true)
	if s.isBlocked("fp2") {
		t.Fatal("human fingerprint should not be auto-blocked")
	}

	// Manual block/unblock sticks and clears the auto flag.
	if !s.SetBlocked("fp1", false) {
		t.Fatal("SetBlocked should find fp1")
	}
	if s.isBlocked("fp1") || s.records["fp1"].Auto {
		t.Fatal("unblock should clear blocked and auto")
	}
	s.SetBlocked("fp1", true)
	if s.records["fp1"].Auto {
		t.Fatal("manual block must not carry the auto flag")
	}
}

func TestBotStoreClearAutoKeepsManual(t *testing.T) {
	s := &botStore{records: map[string]*botRecord{}}
	s.observe("auto1", "1.1.1.1", "curl/8", "user-agent", true)
	s.observe("man1", "2.2.2.2", "curl/8", "user-agent", true)
	s.SetBlocked("man1", true)

	if n := s.ClearAuto(); n != 1 {
		t.Fatalf("expected 1 cleared, got %d", n)
	}
	if s.isBlocked("auto1") {
		t.Fatal("auto block should be cleared")
	}
	if !s.isBlocked("man1") {
		t.Fatal("manual block must survive ClearAuto")
	}
}

func TestBotStoreObserveUpdatesHits(t *testing.T) {
	s := &botStore{records: map[string]*botRecord{}}
	before := time.Now().Add(-time.Second)
	s.observe("fp", "1.2.3.4", "ua", "", false)
	s.observe("fp", "1.2.3.4", "ua", "", false)
	r := s.records["fp"]
	if r.Hits != 2 {
		t.Fatalf("expected 2 hits, got %d", r.Hits)
	}
	if r.LastSeen.Before(before) {
		t.Fatal("LastSeen not updated")
	}
}

func TestBotguardListCounts(t *testing.T) {
	botguard.mu.Lock()
	botguard.records = map[string]*botRecord{}
	botguard.mu.Unlock()
	botguard.observe("a", "1.1.1.1", "curl/8", "user-agent", true)
	botguard.observe("b", "2.2.2.2", "curl/8", "user-agent", true)
	botguard.SetBlocked("b", true)
	botguard.markHuman("c")

	_, counts := BotguardList()
	if counts["total"] != 3 || counts["blocked"] != 2 || counts["auto"] != 1 || counts["human"] != 1 {
		t.Fatalf("unexpected counts: %+v", counts)
	}
}

