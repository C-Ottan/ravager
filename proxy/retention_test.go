package proxy

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The side logs are append-only and written once per captured cookie. On a box
// left running they must not grow without limit.
func TestSideLogRotates(t *testing.T) {
	dir := t.TempDir()
	ds := NewDataStore(dir, nil)

	path := filepath.Join(dir, "sessions.jsonl")
	// Fill past the cap with one big record rather than millions of small ones.
	big := make([]byte, sideLogMax+1024)
	for i := range big {
		big[i] = 'x'
	}
	if err := os.WriteFile(path, big, 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}

	ds.appendJSONL("sessions.jsonl", map[string]string{"k": "v"})

	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("expected rotated file: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat new log: %v", err)
	}
	if info.Size() >= sideLogMax {
		t.Fatalf("new log is %d bytes, expected a fresh file", info.Size())
	}
}

// The page archive is bounded by distinct pages, not by traffic, but nothing
// used to remove old ones. Past the cap the oldest must go.
func TestDumpHTMLPrunesOldest(t *testing.T) {
	dir := t.TempDir()
	htmlDir := filepath.Join(dir, "html")
	if err := os.MkdirAll(htmlDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	// Seed more than the cap, with distinct ages so "oldest" is well defined.
	total := dumpHTMLMaxFiles + 50
	base := time.Now().Add(-time.Hour)
	for i := 0; i < total; i++ {
		p := filepath.Join(htmlDir, fmt.Sprintf("page-%05d.html", i))
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
		mod := base.Add(time.Duration(i) * time.Second)
		if err := os.Chtimes(p, mod, mod); err != nil {
			t.Fatalf("chtimes %d: %v", i, err)
		}
	}

	e := &Engine{store: &DataStore{dir: dir}}
	e.pruneHTML(htmlDir)

	entries, err := os.ReadDir(htmlDir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != dumpHTMLMaxFiles {
		t.Fatalf("kept %d files, want %d", len(entries), dumpHTMLMaxFiles)
	}
	// The 50 oldest are the ones that should be gone.
	for i := 0; i < 50; i++ {
		name := fmt.Sprintf("page-%05d.html", i)
		if _, err := os.Stat(filepath.Join(htmlDir, name)); err == nil {
			t.Fatalf("oldest file %s survived pruning", name)
		}
	}
	if _, err := os.Stat(filepath.Join(htmlDir, fmt.Sprintf("page-%05d.html", total-1))); err != nil {
		t.Fatalf("newest file was pruned: %v", err)
	}
}

// persist must never leave a half-written victims.jsonl, so a restart in the
// middle of a save cannot lose every capture before it.
func TestPersistIsAtomic(t *testing.T) {
	dir := t.TempDir()
	ds := NewDataStore(dir, nil)
	ds.UpsertCredential("v1", "a@b.test", "pw", nil, "1.2.3.4", "ua", "/", "t")

	path := filepath.Join(dir, "victims.jsonl")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("victims file missing: %v", err)
	}

	// No temporary files may be left behind after a successful save.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, en := range entries {
		if len(en.Name()) > 8 && en.Name()[:8] == "victims." && en.Name() != "victims.jsonl" {
			t.Fatalf("leftover temp file %s", en.Name())
		}
	}

	// And the file must still parse as one record per line.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		t.Fatal("victims.jsonl is not newline terminated")
	}
}
