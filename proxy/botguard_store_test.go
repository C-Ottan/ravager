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

func TestBotStoreBlockedISPBeatsHuman(t *testing.T) {
	botguard.mu.Lock()
	botguard.records = map[string]*botRecord{"fp1": {Hash: "fp1", Human: true, ISP: "Amazon.com"}}
	botguard.blockedISPs = map[string]bool{}
	botguard.mu.Unlock()
	botguard.observe("fp1", "1.2.3.4", "ua", "", false)
	if botguard.isBlocked("fp1") {
		t.Fatal("Amazon is not blocked until the operator names it")
	}
	if n, ok := BotguardSetISP("amazon", true); !ok || n != 1 {
		t.Fatalf("SetISP: n=%d ok=%v", n, ok)
	}
	if r := botguard.records["fp1"]; !r.Blocked || r.Reason != "isp" {
		t.Fatalf("expected isp block, got %+v", r)
	}
	if n, _ := BotguardSetISP("amazon", false); n != 1 {
		t.Fatalf("expected 1 unblocked, got %d", n)
	}
	if botguard.isBlocked("fp1") {
		t.Fatal("removing the ISP should unblock the record")
	}
}

func TestParseBotguardHashes(t *testing.T) {
	tsv := "hash\tverdict\treason\thits\n" +
		"0123456789abcdef\tblocked\tuser-agent\t4\n" +
		"fedcba9876543210\tobserved\t\t1\n"
	got := ParseBotguardHashes(tsv)
	if len(got) != 2 || got[0] != "0123456789abcdef" || got[1] != "fedcba9876543210" {
		t.Fatalf("tsv parse = %v", got)
	}
	js := `[{"hash":"aabbccddeeff0011","hits":3}]`
	if got := ParseBotguardHashes(js); len(got) != 1 || got[0] != "aabbccddeeff0011" {
		t.Fatalf("json parse = %v", got)
	}
	if got := ParseBotguardHashes("not a hash\n"); len(got) != 0 {
		t.Fatalf("garbage parsed as %v", got)
	}
}

func TestBotguardBlockHashesSkipsAlready(t *testing.T) {
	botguard.mu.Lock()
	botguard.records = map[string]*botRecord{}
	botguard.mu.Unlock()
	newly, already := BotguardBlockHashes([]string{"0123456789abcdef", "fedcba9876543210"})
	if len(newly) != 2 || already != 0 {
		t.Fatalf("first import: newly=%v already=%d", newly, already)
	}
	newly, already = BotguardBlockHashes([]string{"0123456789abcdef", "1111222233334444"})
	if len(newly) != 1 || already != 1 {
		t.Fatalf("second import: newly=%v already=%d", newly, already)
	}
	if !botguard.isBlocked("1111222233334444") {
		t.Fatal("unknown hash should be pre-blocked")
	}
}

