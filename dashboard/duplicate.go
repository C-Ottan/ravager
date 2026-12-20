package dashboard

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"ravager/proxy"
)

// handlePhishletDuplicate copies a phishlet file under a new name and binds the
// copy to a domain. A campaign is keyed by phishlet name and holds exactly one
// domain, so running a second domain means a second phishlet file: rebinding
// the original would steal its domain instead of adding one.
//
// The copy keeps every byte of the original's behaviour (hosts, tokens,
// rewrite rules, credentials) and only its identity changes: the "name" field
// and phish_domain. Values are carried as json.RawMessage so the hand-tuned
// byte sequences in the file survive the round trip untouched.
func (s *Server) handlePhishletDuplicate(w http.ResponseWriter, r *http.Request) {
	src := phishletName(r.PathValue("name"))
	if src == "" {
		http.Error(w, "bad name", http.StatusBadRequest)
		return
	}
	var req struct {
		Name   string `json:"name"`
		Domain string `json:"domain"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	domain := strings.ToLower(strings.TrimSpace(req.Domain))

	dir := s.mgr.Campaigns().Dir()
	body, err := os.ReadFile(filepath.Join(dir, src+".json"))
	if err != nil {
		http.Error(w, "no such phishlet", http.StatusNotFound)
		return
	}

	dst := phishletName(req.Name)
	if dst == "" {
		dst = nextCopyName(dir, src)
	}
	if dst == src {
		http.Error(w, "the copy needs a different name", http.StatusBadRequest)
		return
	}
	dstPath := filepath.Join(dir, dst+".json")
	if _, err := os.Stat(dstPath); err == nil {
		http.Error(w, "phishlet "+dst+" already exists", http.StatusConflict)
		return
	}

	stamped, ok := rewriteIdentity(body, dst, domain, src)
	if !ok {
		http.Error(w, "phishlet "+src+" is not valid json", http.StatusBadRequest)
		return
	}
	if err := os.WriteFile(dstPath, stamped, 0o644); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	// A copy with no domain stays idle until one is assigned, the same way an
	// imported phishlet does.
	if err := s.mgr.AddCampaign(dst, domain, domain != ""); err != nil {
		os.Remove(dstPath)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"name":   dst,
		"from":   src,
		"domain": domain,
		"hosts":  s.hostsFor(dst),
	})
}

// nextCopyName finds the first free "<name>-2", "<name>-3" ... in dir.
func nextCopyName(dir, base string) string {
	for i := 2; i < 1000; i++ {
		cand := base + "-" + strconv.Itoa(i)
		if _, err := os.Stat(filepath.Join(dir, cand+".json")); err != nil {
			return cand
		}
	}
	return base + "-copy"
}

// rewriteIdentity sets the phishlet's own name and phish_domain and points it
// at the template it was copied from, so one edit to the template reaches this
// domain too. The copy keeps its own landing page and brand.
func rewriteIdentity(body []byte, name, domain, base string) ([]byte, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(proxy.StripJSONComments(body), &fields); err != nil {
		return nil, false
	}
	quotedName, err := json.Marshal(name)
	if err != nil {
		return nil, false
	}
	fields["name"] = quotedName
	if base != "" && base != name {
		quotedBase, err := json.Marshal(base)
		if err != nil {
			return nil, false
		}
		fields["extends"] = quotedBase
	}
	if domain != "" {
		quotedDomain, err := json.Marshal(domain)
		if err != nil {
			return nil, false
		}
		fields["phish_domain"] = quotedDomain
	}
	out, err := json.MarshalIndent(fields, "", "  ")
	if err != nil {
		return nil, false
	}
	return append(out, '\n'), true
}
