package dashboard

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestPanelResultStatus(t *testing.T) {
	dir := t.TempDir()
	old, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })

	// No result file yet: not ok, not running.
	s := &Server{}
	rec := httptest.NewRecorder()
	s.handleApplyDashboardStatus(rec, httptest.NewRequest("GET", "/api/settings/dashboard-host", nil))
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"ok":false`) {
		t.Fatalf("body %s", rec.Body.String())
	}

	// Helper wrote OK.
	os.MkdirAll("data", 0o755)
	os.WriteFile("data/panel-result.txt", []byte("OK\n"), 0o644)
	rec = httptest.NewRecorder()
	s.handleApplyDashboardStatus(rec, httptest.NewRequest("GET", "/api/settings/dashboard-host", nil))
	if !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("body %s", rec.Body.String())
	}

	// Running marker wins over the file.
	os.WriteFile("data/panel-running", []byte("RUNNING"), 0o644)
	rec = httptest.NewRecorder()
	s.handleApplyDashboardStatus(rec, httptest.NewRequest("GET", "/api/settings/dashboard-host", nil))
	if !strings.Contains(rec.Body.String(), `"running":true`) {
		t.Fatalf("body %s", rec.Body.String())
	}
}
