package dashboard

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A report is owed when none has ever gone out, and not again until a day has
// passed. The stamp lives on disk so a service restart resumes the countdown
// instead of resetting it.
func TestDailyReportDue(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	os.MkdirAll("data", 0o755)

	if !dueDailyReport(time.Now()) {
		t.Fatal("a report is due when none has ever been sent")
	}
	saveDailyReportState(dailyReportState{LastSent: time.Now()})
	if dueDailyReport(time.Now()) {
		t.Fatal("a report is due again immediately after one went out")
	}
	if !dueDailyReport(time.Now().Add(24*time.Hour + time.Minute)) {
		t.Fatal("a report is not due after a day")
	}
}

// The stamp survives a restart: a second process reads the same file and does
// not send a duplicate.
func TestDailyReportStatePersists(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	os.MkdirAll("data", 0o755)

	sent := time.Now().Add(-2 * time.Hour)
	saveDailyReportState(dailyReportState{LastSent: sent})

	if _, err := os.Stat(filepath.Join("data", "dailyreport.json")); err != nil {
		t.Fatalf("state file missing: %v", err)
	}
	st := loadDailyReportState()
	if st.LastSent.IsZero() || time.Since(st.LastSent) < time.Hour {
		t.Fatalf("state not reloaded: %+v", st)
	}
	if dueDailyReport(time.Now()) {
		t.Fatal("a report is due two hours after one went out")
	}
}
