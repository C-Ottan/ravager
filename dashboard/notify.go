// ── dashboard/notify.go ─────────────────────────────────────
package dashboard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"ravager/proxy"
)

// dropPort is the host without its ":443" tail, for anything user facing.
func dropPort(host string) string {
	if i := strings.LastIndex(host, ":"); i > 0 && !strings.Contains(host[i:], "]") {
		return host[:i]
	}
	return host
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// notification is one row in the bell panel. The id is stable per source so
// the browser can remember what was read, while the stamp moves whenever the
// same source produces a new event — a re-capture is therefore unread again.
type notification struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Title string `json:"title"`
	Body  string `json:"body"`
	Time  string `json:"time"`
	Stamp string `json:"stamp"`
	Page  string `json:"page"`
	Ref   string `json:"ref"`
	Count int    `json:"count"`

	at    time.Time
	sortN int
}

// handleNotifications turns the victim store into one bell item per
// authenticated identity. A lure open is not news — only a session that
// actually produced a password or a cookie rings. The stamp carries the epoch
// and last-seen time, so a returning victim wakes the same item up again
// instead of stacking a duplicate beside it.
func (s *Server) handleNotifications(w http.ResponseWriter, r *http.Request) {
	items := make([]*notification, 0, 64)

	for _, v := range s.store.GetVictims() {
		if v == nil || v.ID == "" {
			continue
		}
		// No password and no cookie means the visitor never signed in.
		if v.Password == "" && len(v.Tokens) == 0 {
			continue
		}
		at := v.LastSeen
		if at.IsZero() {
			at = v.FirstSeen
		}
		if at.IsZero() {
			continue
		}

		title := v.Username
		if title == "" {
			title = v.Name
		}
		if title == "" {
			title = "Anonymous visitor"
		}

		body := v.Phishlet
		if ip := dropPort(v.IP); ip != "" {
			body += " · " + ip
		}
		if n := len(v.Tokens); n > 0 {
			body += fmt.Sprintf(" · %d cookie%s", n, plural(n))
		}
		if v.Password != "" {
			body += " · password"
		}

		n := &notification{
			ID:    "capture:" + v.ID,
			Kind:  "capture",
			Page:  "sessions",
			Ref:   v.ID,
			Title: title,
			Body:  body,
			Time:  at.Format(time.RFC3339),
			Stamp: fmt.Sprintf("capture:%s@%d#%d", v.ID, at.UnixNano(), v.Epoch),
			Count: 1,
			at:    at,
		}
		items = append(items, n)
	}

	// Auto-blocked fingerprints ring the bell too, so a bot caught at the edge
	// is visible without opening the Botguard page. One item per fingerprint,
	// stamped on the moment it was blocked: a later sighting does not re-ring
	// the same block, so the bell stays quiet once you have seen it.
	if list, _ := proxy.BotguardList(); len(list) > 0 {
		for _, r := range list {
			if r == nil || !r.Auto || !r.Blocked {
				continue
			}
			at := r.BlockedAt
			if at.IsZero() {
				at = r.LastSeen
			}
			if at.IsZero() {
				at = r.FirstSeen
			}
			if at.IsZero() {
				continue
			}
			body := r.Reason
			if body == "" {
				body = "auto-blocked"
			}
			if r.LastIP != "" {
				body += " · " + dropPort(r.LastIP)
			}
			if r.ISP != "" {
				body += " · " + r.ISP
			}
			items = append(items, &notification{
				ID:    "botguard:" + r.Hash,
				Kind:  "botguard",
				Page:  "botguard",
				Ref:   r.Hash,
				Title: "Bot blocked: " + r.Hash,
				Body:  body,
				Time:  at.Format(time.RFC3339),
				Stamp: fmt.Sprintf("botguard:%s@%d", r.Hash, at.UnixNano()),
				Count: 1,
				at:    at,
			})
		}
	}

	// A blocked fingerprint that asked for a live lure path clicked a real
	// link. That is the one case where a human may have been turned away, so
	// it gets its own bell item instead of hiding in the log stream.
	if list, _ := proxy.BotguardList(); len(list) > 0 {
		for _, r := range list {
			if r == nil || !r.Blocked || !r.AfterLure {
				continue
			}
			at := r.LastSeen
			if at.IsZero() {
				at = r.BlockedAt
			}
			if at.IsZero() {
				continue
			}
			body := "clicked a live lure path"
			if r.ISP != "" {
				body += " \u00b7 " + r.ISP
			}
			if r.LastIP != "" {
				body += " \u00b7 " + dropPort(r.LastIP)
			}
			items = append(items, &notification{
				ID:    "botguard-lure:" + r.Hash,
				Kind:  "botguard",
				Page:  "botguard",
				Ref:   r.Hash,
				Title: "Possible human blocked: " + r.Hash,
				Body:  body,
				Time:  at.Format(time.RFC3339),
				Stamp: fmt.Sprintf("botguard-lure:%s@%d", r.Hash, at.UnixNano()),
				Count: 1,
				at:    at,
			})
		}
	}

	// A phish domain that Google Safe Browsing has listed rings the bell with
	// the threat category, so a burned domain is visible without opening the
	// Domains page. The stamp is pinned to the moment it was flagged, not to
	// every later poll.
	if s.rep != nil {
		for _, rep := range s.rep.snapshot() {
			if !rep.Flagged || rep.Checked.IsZero() {
				continue
			}
			at := rep.Since
			if at.IsZero() {
				at = rep.Checked
			}
			cats := strings.Join(rep.Categories, ", ")
			if cats == "" {
				cats = "listed"
			}
			items = append(items, &notification{
				ID:    "domain:" + rep.Domain,
				Kind:  "domain",
				Page:  "domains",
				Ref:   rep.Domain,
				Title: "Domain flagged: " + rep.Domain,
				Body:  "Google Safe Browsing \u00b7 " + cats,
				Time:  at.Format(time.RFC3339),
				Stamp: fmt.Sprintf("domain:%s@%d", rep.Domain, at.UnixNano()),
				Count: 1,
				at:    at,
			})
		}
	}

	sort.Slice(items, func(i, j int) bool { return items[i].at.After(items[j].at) })
	if len(items) > 40 {
		items = items[:40]
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"items": items, "now": time.Now().Format(time.RFC3339)})
}
