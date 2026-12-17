package proxy

import "testing"

// One capture is one alert. The completion marker lands on the auth host and
// then again from the app bootstrap, so MarkComplete gets called repeatedly for
// the same session.
func TestRepeatedCompletionAlertsOnce(t *testing.T) {
	ds := NewDataStore("", nil)
	ds.UpsertCredential("v1", "a@example.com", "pw", nil, "", "", "", "ph")

	v := ds.victims["v1"]
	ds.MarkComplete(v)
	if v.ReportedEpoch != v.Epoch+1 {
		t.Fatalf("ReportedEpoch = %d, want %d", v.ReportedEpoch, v.Epoch+1)
	}
	if got := ds.gen["v1"]; got != 1 {
		t.Fatalf("gen = %d, want 1", got)
	}

	ds.MarkComplete(v)
	ds.MarkComplete(v)
	if got := ds.gen["v1"]; got != 1 {
		t.Fatalf("gen = %d after repeats, want 1", got)
	}
}

// A different account signing in on the same browser is a second capture and
// has to alert. Regression: the persisted ReportedEpoch used to survive the
// identity change and swallow the second account silently.
func TestSecondIdentityOnSameVictimAlertsAgain(t *testing.T) {
	ds := NewDataStore("", nil)
	ds.UpsertCredential("v1", "first@example.com", "pw1", nil, "", "", "", "ph")

	v := ds.victims["v1"]
	ds.MarkComplete(v)
	if got := ds.gen["v1"]; got != 1 {
		t.Fatalf("first capture gen = %d, want 1", got)
	}

	ds.UpsertCredential("v1", "second@example.com", "pw2", nil, "", "", "", "ph")

	if v.Username != "second@example.com" {
		t.Fatalf("username = %q, want second@example.com", v.Username)
	}
	if v.Epoch != 1 {
		t.Fatalf("epoch = %d after identity change, want 1", v.Epoch)
	}
	if v.ReportedEpoch != 0 {
		t.Fatalf("ReportedEpoch = %d after identity change, want 0", v.ReportedEpoch)
	}

	ds.MarkComplete(v)
	if got := ds.gen["v1"]; got != 2 {
		t.Fatalf("second capture gen = %d, want 2", got)
	}
}

// Same account, same record: the epoch does not move and nothing re-alerts.
func TestSameIdentityDoesNotBumpEpoch(t *testing.T) {
	ds := NewDataStore("", nil)
	ds.UpsertCredential("v1", "a@example.com", "pw", nil, "", "", "", "ph")
	ds.UpsertCredential("v1", "a@example.com", "pw", nil, "", "", "", "ph")

	if v := ds.victims["v1"]; v.Epoch != 0 {
		t.Fatalf("epoch = %d, want 0", v.Epoch)
	}
}
