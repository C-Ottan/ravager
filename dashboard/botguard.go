// ── dashboard/botguard.go ────────────────────────────────────
package dashboard

import (
	"encoding/json"
	"net/http"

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

