package proxy

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func zeroTime() time.Time { return time.Time{} }

func TestSQLitePersistsVictimAndCredentials(t *testing.T) {
	dir := t.TempDir()
	ds := NewDataStore(dir, nil)
	defer ds.Close()
	if ds.db == nil {
		t.Fatal("sqlite did not open")
	}

	ds.UpsertCredential("v1", "a@b.test", "pw1", map[string]string{"k": "v"}, "1.2.3.4", "ua", "/login", "o365")
	ds.UpsertSession("v1", "login.microsoftonline.com", "ESTSAUTHPERSISTENT", "TOK", "1.2.3.4", "o365", zeroTime())
	ds.UpsertCredential("v1", "a@b.test", "pw2", nil, "1.2.3.4", "ua", "/login", "o365")
	ds.MarkComplete(ds.victimByID("v1"))

	stats := ds.SQLiteStats()
	if stats["victims"] != 1 {
		t.Fatalf("victims = %d, want 1", stats["victims"])
	}
	if stats["credentials"] != 2 {
		t.Fatalf("credentials = %d, want 2", stats["credentials"])
	}
	if stats["sessions"] != 1 {
		t.Fatalf("sessions = %d, want 1", stats["sessions"])
	}

	// Reopen from disk: the victim must come back from SQLite even if the
	// JSONL ledger is gone.
	ds.Close()
	os.Remove(filepath.Join(dir, "victims.jsonl"))
	ds2 := NewDataStore(dir, nil)
	defer ds2.Close()
	got := ds2.GetVictims()
	if len(got) != 1 || got[0].Username != "a@b.test" {
		t.Fatalf("restored victims = %+v", got)
	}
}

func TestSQLiteDeleteRemovesRows(t *testing.T) {
	dir := t.TempDir()
	ds := NewDataStore(dir, nil)
	defer ds.Close()
	ds.UpsertCredential("v1", "a@b.test", "pw", nil, "1.2.3.4", "ua", "/", "t")
	ds.UpsertSession("v1", "d", "n", "v", "1.2.3.4", "t", zeroTime())

	if !ds.DeleteVictim("v1") {
		t.Fatal("delete failed")
	}
	stats := ds.SQLiteStats()
	if stats["victims"] != 0 || stats["credentials"] != 0 || stats["sessions"] != 0 {
		t.Fatalf("rows survived delete: %+v", stats)
	}
}
