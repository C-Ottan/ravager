package dashboard

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
)

// certHelperPath is the root helper install.sh writes. The panel runs as the
// unprivileged ravager user, so issuing a certificate goes through sudo.
const certHelperPath = "/usr/local/bin/ravager-cert"

// certNames returns every DNS name the certificates this process serves cover.
// main wires it to the TLS reloader; nil means the process serves no TLS.
var certNames func() []string

// SetCertNames installs the local certificate-name source used by the Domains
// page to report which phish hosts the live certificate is missing.
func SetCertNames(fn func() []string) { certNames = fn }

// expectedCertHosts is every hostname the single proxy certificate has to
// cover: each campaign domain, every phish host under it, and the panel host.
func (s *Server) expectedCertHosts() []string {
	seen := map[string]bool{}
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(h, ".")))
		if h != "" {
			seen[h] = true
		}
	}
	for _, c := range s.mgr.Campaigns().List() {
		if c.Domain == "" {
			continue
		}
		// One apex + wildcard covers every phish_sub: the certificate is a
		// single SAN block instead of one entry per phish host (~19 for
		// o365-unified), and a new subdomain needs no re-issue.
		add(c.Domain)
		add("*." + c.Domain)
	}
	if d := s.DashboardHost(); d != "" {
		add(d)
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// certCovered reports whether a certificate name list covers host, allowing a
// single-label wildcard such as *.example.com.
func certCovered(have map[string]bool, host string) bool {
	if have[host] {
		return true
	}
	if i := strings.Index(host, "."); i > 0 {
		if have["*."+host[i+1:]] {
			return true
		}
	}
	return false
}

// missingCertHosts lists expected hosts the loaded certificate does not cover.
func (s *Server) missingCertHosts() []string {
	if certNames == nil {
		return nil
	}
	have := map[string]bool{}
	for _, n := range certNames() {
		have[strings.ToLower(strings.TrimSpace(n))] = true
	}
	var miss []string
	for _, h := range s.expectedCertHosts() {
		if !certCovered(have, h) {
			miss = append(miss, h)
		}
	}
	return miss
}

// missingFor narrows the global missing-host list to the names under one
// domain, so the Domains page can flag the row that actually needs a cert.
func missingFor(missing []string, domain string) []string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return nil
	}
	suffix := "." + domain
	var out []string
	for _, h := range missing {
		if h == domain || strings.HasSuffix(h, suffix) {
			out = append(out, h)
		}
	}
	return out
}

// certResultPath is where the root helper writes the certbot output. The
// helper stops ravager for the standalone challenge, so the request that
// started it dies with the process; the dashboard reads this file instead.
const certResultPath = "data/cert-result.txt"

// panelHelperPath is the root helper behind "Apply dashboard hostname". It
// restarts the service and, when the new panel host is outside the wildcard
// of the phish domains, re-issues the certificate first.
const panelHelperPath = "/usr/local/bin/ravager-panel"

const panelResultPath = "data/panel-result.txt"

// handleApplyDashboard applies a newly saved dashboard hostname: it starts
// the root helper detached (cert re-issue when needed + restart) and returns
// at once. The Settings page reads panelResultPath to show the outcome.
func (s *Server) handleApplyDashboard(w http.ResponseWriter, r *http.Request) {
	hosts := s.expectedCertHosts()
	certName := ""
	for _, c := range s.mgr.Campaigns().List() {
		if c.Domain != "" {
			certName = strings.ToLower(strings.TrimSpace(c.Domain))
			break
		}
	}
	args := append([]string{"-n", panelHelperPath, certName, s.DashboardHost()}, hosts...)
	cmd := exec.Command("sudo", args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		http.Error(w, "start helper: "+err.Error(), http.StatusInternalServerError)
		return
	}
	go func() {
		if err := cmd.Wait(); err != nil {
			if cur, _ := os.ReadFile(panelResultPath); strings.Contains(string(cur), "FAILED") {
				return
			}
			msg := "FAILED\npanel helper did not start: " + err.Error()
			if s := strings.TrimSpace(stderr.String()); s != "" {
				msg += "\n" + s
			}
			_ = os.WriteFile(panelResultPath, []byte(msg), 0o644)
		}
	}()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"started": true})
}

// handleApplyDashboardStatus reports the last panel-helper run.
func (s *Server) handleApplyDashboardStatus(w http.ResponseWriter, r *http.Request) {
	data, _ := os.ReadFile(panelResultPath)
	out := strings.TrimSpace(string(data))
	_, runErr := os.Stat("data/panel-running")
	res := map[string]any{
		"ok":      out != "" && !strings.Contains(out, "\nFAILED") && !strings.HasPrefix(out, "FAILED"),
		"running": runErr == nil,
		"output":  out,
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(res)
}

// handleDomainCert starts the root helper detached and returns at once. The
// helper stops the service, runs certbot, copies the new pair into place and
// starts the service again; the TLS reloader picks the pair up on its own.
func (s *Server) handleDomainCert(w http.ResponseWriter, r *http.Request) {
	hosts := s.expectedCertHosts()
	if len(hosts) == 0 {
		http.Error(w, "no campaign domains configured", http.StatusBadRequest)
		return
	}
	// The helper takes the certificate lineage name first, then every host.
	// The first campaign domain is the lineage the installer created.
	certName := hosts[0]
	for _, c := range s.mgr.Campaigns().List() {
		if c.Domain != "" {
			certName = strings.ToLower(strings.TrimSpace(c.Domain))
			break
		}
	}
	args := append([]string{"-n", certHelperPath, certName}, hosts...)
	cmd := exec.Command("sudo", args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		http.Error(w, "start helper: "+err.Error(), http.StatusInternalServerError)
		return
	}
	go func() {
		// If sudo itself fails (no rule, missing binary, bounding set) the
		// helper never runs and never writes the result file. Record the
		// reason here so the page shows it instead of timing out.
		if err := cmd.Wait(); err != nil {
			// The helper writes its own FAILED line when it can; only fill in
			// the gap when sudo never got that far.
			if cur, _ := os.ReadFile(certResultPath); strings.Contains(string(cur), "FAILED") {
				return
			}
			msg := "FAILED\ncertificate helper did not start: " + err.Error()
			if s := strings.TrimSpace(stderr.String()); s != "" {
				msg += "\n" + s
			}
			_ = os.WriteFile(certResultPath, []byte(msg), 0o644)
		}
	}()
	reportMu.Lock()
	reportCache = map[string]domainReport{}
	reportMu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"started": true, "hosts": hosts})
}

// handleDomainCertStatus reports the last helper run, so the page can show the
// certbot output once the restarted service is answering again.
func (s *Server) handleDomainCertStatus(w http.ResponseWriter, r *http.Request) {
	data, _ := os.ReadFile(certResultPath)
	out := strings.TrimSpace(string(data))
	_, runErr := os.Stat("data/cert-running")
	res := map[string]any{
		"ok":      out != "" && !strings.Contains(out, "\nFAILED") && !strings.HasPrefix(out, "FAILED"),
		"running": runErr == nil,
		"output":  out,
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(res)
}
