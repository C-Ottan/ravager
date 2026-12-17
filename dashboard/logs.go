// ── dashboard/logs.go ────────────────────────────────────────
package dashboard

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"time"
)

// logEntry is one line in the activity feed. Everything the proxy records on
// disk becomes one of these, so the Logs page needs no separate journal.
type logEntry struct {
	Time     time.Time      `json:"time"`
	Level    string         `json:"level"`
	Source   string         `json:"source"`
	Message  string         `json:"message"`
	Victim   string         `json:"victim"`
	Phishlet string         `json:"phishlet"`
	Detail   map[string]any `json:"detail,omitempty"`
}

// readJSONL streams a JSONL file and hands each record to fn.
func readJSONL(path string, fn func(map[string]any)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec map[string]any
		if json.Unmarshal(line, &rec) != nil {
			continue
		}
		fn(rec)
	}
	return sc.Err()
}

func str(rec map[string]any, key string) string {
	if v, ok := rec[key].(string); ok {
		return v
	}
	return ""
}

func num(rec map[string]any, key string) int {
	if v, ok := rec[key].(float64); ok {
		return int(v)
	}
	return 0
}

func parseTS(v string) time.Time {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, v); err == nil {
			return t
		}
	}
	return time.Time{}
}

// handleLogs merges the capture and credential ledgers into one activity feed,
// newest first.
func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	entries := make([]logEntry, 0, 256)

	readJSONL("data/captures.jsonl", func(rec map[string]any) {
		ts := parseTS(str(rec, "timestamp"))
		if ts.IsZero() {
			return
		}
		phishlet := str(rec, "phishlet")
		if phishlet == "" {
			phishlet = "—"
		}
		msg := fmt.Sprintf("%s capture from %s", phishlet, str(rec, "ip"))
		if u := str(rec, "username"); u != "" {
			msg += " as " + u
		}
		if n := num(rec, "token_count"); n > 0 {
			msg += fmt.Sprintf(" (%d tokens)", n)
		}
		entries = append(entries, logEntry{
			Time: ts, Level: "info", Source: "capture", Message: msg,
			Victim: str(rec, "victim_id"), Phishlet: str(rec, "phishlet"), Detail: rec,
		})
	})

	readJSONL("data/credentials.jsonl", func(rec map[string]any) {
		ts := parseTS(str(rec, "timestamp"))
		if ts.IsZero() {
			return
		}
		level := "info"
		user := str(rec, "username")
		if user == "" {
			user = str(rec, "victim_id")
		}
		msg := "username " + user
		if str(rec, "password") != "" {
			msg += " with password"
			level = "success"
		}
		entries = append(entries, logEntry{
			Time: ts, Level: level, Source: "credential", Message: msg,
			Victim: str(rec, "victim_id"), Phishlet: str(rec, "phishlet"), Detail: rec,
		})
	})

	readJSONL("data/sessions.jsonl", func(rec map[string]any) {
		ts := parseTS(str(rec, "timestamp"))
		if ts.IsZero() {
			return
		}
		entries = append(entries, logEntry{
			Time:     ts,
			Level:    "success",
			Source:   "session",
			Message:  fmt.Sprintf("cookie %s from %s", str(rec, "name"), str(rec, "domain")),
			Victim:   str(rec, "victim_id"),
			Phishlet: str(rec, "phishlet"),
			Detail:   rec,
		})
	})

	sort.Slice(entries, func(i, j int) bool { return entries[i].Time.After(entries[j].Time) })
	if len(entries) > 200 {
		entries = entries[:200]
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(entries)
}
