// ── dashboard/dailyreport.go ─────────────────────────────────
package dashboard

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"ravager/proxy"
)

// dailyReportInterval is how often the status report is pushed to Telegram.
const dailyReportInterval = 24 * time.Hour

// StartDailyReport launches the background loop that sends a system status
// report to Telegram once a day. It is a no-op when Telegram is not configured.
// The first report is sent one interval after start so a restart does not spam
// the chat.
func StartDailyReport(store *proxy.DataStore, logPath string) {
	go func() {
		t := time.NewTicker(dailyReportInterval)
		defer t.Stop()
		for range t.C {
			sendDailyReport(store, logPath)
		}
	}()
}

// SendDailyReport builds and sends one status message. If the log contains
// error lines from the last day they are attached as a file. Exported so the
// -daily-report flag can run it from cron and exit.
func SendDailyReport(store *proxy.DataStore, logPath string) {
	sendDailyReport(store, logPath)
}

// sendDailyReport builds and sends one status message. If the log contains
// error lines from the last day they are attached as a file.
func sendDailyReport(store *proxy.DataStore, logPath string) {
	s := loadSettings()
	if s == nil || s.TelegramToken == "" || s.TelegramChat == "" {
		return
	}
	tg := proxy.NewTelegramClient(s.TelegramToken, s.TelegramChat)
	if tg == nil {
		return
	}

	snap := proxy.Stats.Snapshot()
	_, botCounts := proxy.BotguardList()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	host, _ := os.Hostname()
	if host == "" {
		host = "server"
	}
	rep := proxy.DailyReport{
		Host:       host,
		Now:        time.Now(),
		Service:    serviceState(),
		Uptime:     time.Duration(snap.Uptime) * time.Second,
		HeapMB:     float64(ms.HeapAlloc) / 1024 / 1024,
		Goroutines: runtime.NumGoroutine(),
		Requests:   snap.Requests,
		Passed:     snap.Authorized,
		Spoofed:    snap.Spoofed,
		Posts:      snap.Posts,
		Errors:     snap.Errors,
		PassRate:   snap.PassRate,
		ErrorRate:  snap.ErrorRate,
		Health:     snap.Health,
		Victims:    len(store.GetVictims()),
		BotTotal:   botCounts["total"],
		BotBlocked: botCounts["blocked"],
		BotAuto:    botCounts["auto"],
		BotHuman:   botCounts["human"],
		LogPath:    logPath,
	}
	if logPath != "" {
		rep.ErrorLines = recentErrorLines(logPath, 24*time.Hour)
	}

	msg := proxy.FmtDailyReport(rep)
	if err := tg.SendText(msg); err != nil {
		log.Printf("[RAVAGER] daily report: %v", err)
		return
	}
	if len(rep.ErrorLines) > 0 {
		body := []byte(strings.Join(rep.ErrorLines, "\n") + "\n")
		name := fmt.Sprintf("ravager-errors-%s.log", time.Now().UTC().Format("20060102"))
		tg.SendDocument(name, "📎 <b>Error log</b> — last 24 hours", body)
	}
}

// serviceState reports whether the service is active. On systemd it asks
// systemctl; elsewhere it reports "unknown" rather than guessing.
func serviceState() string {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return "unknown"
	}
	out, err := exec.Command("systemctl", "is-active", "ravager").Output()
	if err != nil {
		return "failed"
	}
	state := strings.TrimSpace(string(out))
	if state == "" {
		return "unknown"
	}
	return state
}

// recentErrorLines returns the log lines from the last window that look like
// errors. The log is plain text with a leading date, so a line is kept when it
// carries an error keyword and its timestamp (when present) is inside the
// window. Lines without a timestamp inherit the last seen timestamp.
func recentErrorLines(path string, window time.Duration) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	cutoff := time.Now().Add(-window)
	var out []string
	var lastTS time.Time
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		ln := sc.Text()
		if ts, ok := parseLogTime(ln); ok {
			lastTS = ts
		}
		if !lastTS.IsZero() && lastTS.Before(cutoff) {
			continue
		}
		low := strings.ToLower(ln)
		if strings.Contains(low, "error") || strings.Contains(low, "failed") ||
			strings.Contains(low, "panic") || strings.Contains(low, "fatal") ||
			strings.Contains(low, "timeout") || strings.Contains(low, "refused") {
			out = append(out, ln)
		}
	}
	return out
}

// parseLogTime reads the leading "2006/01/02 15:04:05" stamp of a log line.
func parseLogTime(ln string) (time.Time, bool) {
	if len(ln) < 19 {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation("2006/01/02 15:04:05", ln[:19], time.Local)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// keep encoding/json referenced for future report extensions.
var _ = json.Marshal
