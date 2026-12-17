package dashboard

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestParseSafeBrowsingReportClean(t *testing.T) {
	body := []byte(")]}'\n[[\"sb.ssr\",1,false,false,false,0,0,1700000000000,\"example.com\",0]]")
	rep, err := parseSafeBrowsingReport(body)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if rep.Flagged || rep.Code != 1 || len(rep.Categories) != 0 {
		t.Fatalf("clean site parsed wrong: %+v", rep)
	}
}

func TestParseSafeBrowsingReportFlagged(t *testing.T) {
	body := []byte(")]}'\n[[\"sb.ssr\",3,false,false,true,0,0,1700000000000,\"phish.example\",0]]")
	rep, err := parseSafeBrowsingReport(body)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !rep.Flagged || rep.Code != 3 || !rep.Phishing {
		t.Fatalf("flagged site parsed wrong: %+v", rep)
	}
	if len(rep.Categories) != 1 || rep.Categories[0] != "phishing / deceptive site" {
		t.Fatalf("categories wrong: %+v", rep.Categories)
	}
}

func TestParseSafeBrowsingReportRejectsHTML(t *testing.T) {
	if _, err := parseSafeBrowsingReport([]byte("<html>sorry</html>")); err == nil {
		t.Fatal("html accepted as a verdict")
	}
}

func TestDomainRepStorePersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "domainrep.json")
	s := newDomainRepStore(path)
	s.put(domainRep{Domain: "A.Example.", Flagged: true, Categories: []string{"phishing"}, Checked: time.Now().UTC()})
	again := newDomainRepStore(path)
	got, ok := again.get("a.example")
	if !ok || !got.Flagged {
		t.Fatalf("verdict not persisted: %+v ok=%v", got, ok)
	}
}

func TestCheckDomainTransitionsAndBackoff(t *testing.T) {
	oldEndpoint, oldClient := domainRepEndpoint, domainRepClient
	defer func() { domainRepEndpoint, domainRepClient = oldEndpoint, oldClient }()

	mode := "flagged"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "flagged":
			w.Write([]byte(")]}'\n[[\"sb.ssr\",3,false,false,true,0,0,1700000000000,\"x\",0]]"))
		case "clean":
			w.Write([]byte(")]}'\n[[\"sb.ssr\",1,false,false,false,0,0,1700000000000,\"x\",0]]"))
		case "throttled":
			http.Redirect(w, r, "https://google.com/sorry", http.StatusFound)
		}
	}))
	defer srv.Close()
	domainRepEndpoint = srv.URL
	domainRepClient = &http.Client{
		Timeout:       2 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}

	s := &Server{rep: newDomainRepStore("")}
	first := s.checkDomain("phish.example")
	if !first.Flagged || first.Since.IsZero() {
		t.Fatalf("first check should be flagged with since: %+v", first)
	}
	since := first.Since
	time.Sleep(2 * time.Millisecond)
	s.checkDomain("phish.example")
	kept, _ := s.rep.get("phish.example")
	if !kept.Since.Equal(since) {
		t.Fatalf("since moved on repeat flag: %v -> %v", since, kept.Since)
	}

	// A rate-limited lookup must not clear the known verdict.
	mode = "throttled"
	got := s.checkDomain("phish.example")
	if !got.Flagged || got.Error == "" {
		t.Fatalf("throttled lookup changed verdict: %+v", got)
	}
	if got.Error != "safe browsing api 302" {
		t.Fatalf("unexpected error: %q", got.Error)
	}

	mode = "clean"
	cleared := s.checkDomain("phish.example")
	if cleared.Flagged {
		t.Fatalf("clean verdict still flagged: %+v", cleared)
	}
}
