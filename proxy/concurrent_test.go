package proxy

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// Many visitors arrive at the same time. Every one of them must end up with
// their own victim record, their own credentials and their own tokens, and no
// capture may be lost or attributed to somebody else.
//
// This is the property a public lure depends on: a link posted to a group chat
// is opened by a dozen people within the same second, and the store is one
// mutex-guarded map shared by all of them.
func TestConcurrentVictimsStaySeparate(t *testing.T) {
	const visitors = 64

	store := NewDataStore("", nil)
	var wg sync.WaitGroup
	start := make(chan struct{})

	for i := 0; i < visitors; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			<-start

			id := fmt.Sprintf("victim-%02d", n)
			user := fmt.Sprintf("user%02d@example.test", n)
			pass := fmt.Sprintf("pass-%02d", n)

			// A first arrival binds no claims, so each one keeps its own ID.
			got := store.BindClaims(id, nil)
			if got != id {
				t.Errorf("victim %s bound to %s", id, got)
				return
			}
			store.UpsertCredential(got, user, pass, nil, "1.2.3.4", "ua", "/", "t")
			store.UpsertSession(got, ".example.test", fmt.Sprintf("TOKEN_%02d", n), "value", "1.2.3.4", "t", time.Time{})
			// The sign-in completed: the dashboard only lists completed
			// captures, and the alert fires on the same set.
			store.MarkComplete(store.victimByID(got))
		}(i)
	}

	close(start)
	wg.Wait()

	victims := store.GetVictims()
	if len(victims) != visitors {
		t.Fatalf("got %d victims, want %d", len(victims), visitors)
	}

	for _, v := range victims {
		var n int
		if _, err := fmt.Sscanf(v.ID, "victim-%02d", &n); err != nil {
			t.Fatalf("unexpected victim id %q", v.ID)
		}
		wantUser := fmt.Sprintf("user%02d@example.test", n)
		wantPass := fmt.Sprintf("pass-%02d", n)
		if v.Username != wantUser {
			t.Errorf("%s username = %q, want %q", v.ID, v.Username, wantUser)
		}
		if v.Password != wantPass {
			t.Errorf("%s password = %q, want %q", v.ID, v.Password, wantPass)
		}
		wantToken := fmt.Sprintf("TOKEN_%02d", n)
		found := false
		for _, tok := range v.Tokens {
			if tok.Name == wantToken {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s missing token %s (has %d tokens)", v.ID, wantToken, len(v.Tokens))
		}
	}
}

// The same browser hitting the proxy on many connections at once must resolve
// to one victim record, not one per request. Claims are what tie the second
// request back to the first, and they are written from every goroutine.
func TestConcurrentClaimsResolveToOneVictim(t *testing.T) {
	store := NewDataStore("", nil)
	const conns = 64

	var wg sync.WaitGroup
	start := make(chan struct{})
	ids := make([]string, conns)

	for i := 0; i < conns; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			<-start
			// Each connection arrives with a fresh cookie but the same flow
			// token, which is what a real browser does across subresources.
			ids[n] = store.BindClaims(fmt.Sprintf("cookie-%02d", n), []string{claimKey("flow", "shared-flow")})
		}(i)
	}

	close(start)
	wg.Wait()

	first := ids[0]
	for i, id := range ids {
		if id != first {
			t.Fatalf("connection %d resolved to %s, want %s", i, id, first)
		}
	}
	// Binding claims does not create a record on its own; the first captured
	// cookie does. Every connection must land on that one record.
	store.UpsertSession(first, ".t.local", "ESTSAUTHPERSISTENT", "v", "1.2.3.4", "t", time.Time{})
	if got := len(store.AllVictims()); got != 1 {
		t.Fatalf("got %d victim records, want 1", got)
	}
}

// A capture reported while other visitors are mid-flight must not be
// swallowed, and must not fire twice for the same epoch.
func TestConcurrentMarkCompleteIsIdempotent(t *testing.T) {
	store := NewDataStore("", nil)
	store.UpsertCredential("v1", "a@b.test", "pw", nil, "1.2.3.4", "ua", "/", "t")

	v := store.victimByID("v1")
	if v == nil {
		t.Fatal("victim missing")
	}

	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			store.MarkComplete(v)
		}()
	}
	close(start)
	wg.Wait()

	store.mu.Lock()
	reported := v.ReportedEpoch
	key := fmt.Sprintf("%s#%d", v.ID, v.Epoch)
	alerted := store.alertedKeys[key]
	store.mu.Unlock()

	if reported != v.Epoch+1 {
		t.Fatalf("ReportedEpoch = %d, want %d", reported, v.Epoch+1)
	}
	if !alerted {
		t.Fatal("alert slot not claimed")
	}
}
