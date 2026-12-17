// ── dashboard/storage.go ─────────────────────────────────────
package dashboard

import (
	"encoding/json"
	"net/http"

	"ravager/proxy"
)

// handleStorage reports the SQLite ledger state so the dashboard can show
// whether the durable store is live and how many rows it holds.
func (s *Server) handleStorage(w http.ResponseWriter, r *http.Request) {
	stats := s.store.SQLiteStats()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"enabled": stats != nil,
		"path":    proxy.SQLitePath("data"),
		"rows":    stats,
	})
}
