// ── dashboard/botguard.go ────────────────────────────────────
package dashboard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"ravager/proxy"
)

// handleBotguardList returns every observed TLS fingerprint with its verdict
// and the summary counts, so the Botguard page can show what is hitting the
// proxy and which fingerprints are blocked.
func (s *Server) handleBotguardList(w http.ResponseWriter, r *http.Request) {
	list, counts := proxy.BotguardList()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"fingerprints": list,
		"counts":       counts,
		"blocked_isps": proxy.BotguardISPs(),
		"suggested":    proxy.BotguardSuggestedISPs(),
	})
}

// handleBotguardBlock toggles the manual block flag for one fingerprint.
func (s *Server) handleBotguardBlock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hash    string `json:"hash"`
		Blocked bool   `json:"blocked"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Hash == "" {
		http.Error(w, "hash required", http.StatusBadRequest)
		return
	}
	if !proxy.BotguardSetBlocked(req.Hash, req.Blocked) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"hash": req.Hash, "blocked": req.Blocked})
}

// handleBotguardClearAuto unblocks every auto-blocked fingerprint.
func (s *Server) handleBotguardClearAuto(w http.ResponseWriter, r *http.Request) {
	n := proxy.BotguardClearAuto()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]int{"cleared": n})
}

// handleBotguardExport downloads the fingerprint list as TSV, filtered the same
// way the page is filtered. The first column is the hash, so the file can be
// edited and uploaded back to block every row in it.
func (s *Server) handleBotguardExport(w http.ResponseWriter, r *http.Request) {
	filter := r.URL.Query().Get("filter")
	list, _ := proxy.BotguardList()
	w.Header().Set("Content-Type", "text/tab-separated-values; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="ravager-botguard.txt"`)
	fmt.Fprintln(w, "hash\tverdict\treason\thits\tpaths\tisp\tcountry\tlast_ip\tlast_ua\tlast_seen")
	for _, rec := range list {
		if rec == nil {
			continue
		}
		if filter == "blocked" && !rec.Blocked {
			continue
		}
		if filter == "auto" && !rec.Auto {
			continue
		}
		if filter == "human" && !rec.Human {
			continue
		}
		if filter == "clean" && (rec.Blocked || rec.Human) {
			continue
		}
		verdict := "observed"
		if rec.Blocked {
			verdict = "blocked"
			if rec.Auto {
				verdict = "auto-blocked"
			}
		} else if rec.Human {
			verdict = "human"
		}
		ua := strings.NewReplacer("\t", " ", "\r", " ", "\n", " ").Replace(rec.LastUA)
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%s\t%s\t%s\t%s\t%s\n",
			rec.Hash, verdict, rec.Reason, rec.Hits, len(rec.Paths),
			rec.ISP, rec.Country, rec.LastIP, ua, rec.LastSeen.UTC().Format("2006-01-02T15:04:05Z"))
	}
}

// handleBotguardImport blocks every fingerprint hash in an uploaded export.
// Rows already blocked are skipped, so the same file can be uploaded again
// after new fingerprints appear.
func (s *Server) handleBotguardImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	hashes := proxy.ParseBotguardHashes(req.Text)
	if len(hashes) == 0 {
		http.Error(w, "no fingerprint hashes found in that file", http.StatusBadRequest)
		return
	}
	newly, already := proxy.BotguardBlockHashes(hashes)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"parsed":  len(hashes),
		"blocked": len(newly),
		"already": already,
		"hashes":  newly,
	})
}

// handleBotguardISP adds or removes one ISP pattern from the blocklist.
func (s *Server) handleBotguardISP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ISP     string `json:"isp"`
		Blocked *bool  `json:"blocked"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ISP) == "" {
		http.Error(w, "isp required", http.StatusBadRequest)
		return
	}
	blocked := true
	if req.Blocked != nil {
		blocked = *req.Blocked
	}
	affected, ok := proxy.BotguardSetISP(req.ISP, blocked)
	if !ok {
		http.Error(w, "bad isp", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"isp":      strings.ToLower(strings.TrimSpace(req.ISP)),
		"blocked":  blocked,
		"affected": affected,
		"isps":     proxy.BotguardISPs(),
	})
}

// handleBotguardBlockHosting blocks every pure hosting ISP seen in the
// traffic in one click.
func (s *Server) handleBotguardBlockHosting(w http.ResponseWriter, r *http.Request) {
	added, affected := proxy.BotguardBlockHostingISPs()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"added":    added,
		"affected": affected,
		"isps":     proxy.BotguardISPs(),
	})
}

