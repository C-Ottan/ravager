package tls

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

// stubConn is a net.Conn that only has to be non-nil: recordFingerprint reads
// hello.Conn to prove the ClientHello came off a real socket, and the remote
// address is passed in separately.
type stubConn struct{ net.Conn }

func (stubConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(192, 168, 0, 171), Port: 1} }

// Two clients behind one NAT share an IP but never a source port. Keying the
// fingerprint table by IP alone let one client's ClientHello overwrite the
// other's, so a browser's requests were judged under the dashboard probe's
// fingerprint (and vice versa) on a lab box where everything is 192.168.x.x.
func TestFingerprintKeyedByAddressNotIP(t *testing.T) {
	fpMu.Lock()
	fpByIP = map[string]fpEntry{}
	fpMu.Unlock()

	a := &tls.ClientHelloInfo{ServerName: "login.t.local", CipherSuites: []uint16{0x1301, 0x1302}, Conn: stubConn{}}
	b := &tls.ClientHelloInfo{ServerName: "login.t.local", CipherSuites: []uint16{0x1303}, Conn: stubConn{}}
	recordFingerprint("192.168.0.171:50001", a)
	recordFingerprint("192.168.0.171:50002", b)

	gotA := FingerprintFor("192.168.0.171:50001")
	gotB := FingerprintFor("192.168.0.171:50002")
	if gotA == "" || gotB == "" {
		t.Fatalf("fingerprint missing: a=%q b=%q", gotA, gotB)
	}
	if gotA == gotB {
		t.Fatalf("two connections from one IP share a fingerprint: %q", gotA)
	}
	if FingerprintFor("192.168.0.171:50003") != "" {
		t.Fatal("unknown port should have no fingerprint")
	}
}

// An entry older than fpTTL is stale and must not be returned.
func TestFingerprintExpires(t *testing.T) {
	fpMu.Lock()
	fpByIP = map[string]fpEntry{"10.0.0.1:1234": {hash: "deadbeef", seen: time.Now().Add(-2 * fpTTL)}}
	fpMu.Unlock()
	if got := FingerprintFor("10.0.0.1:1234"); got != "" {
		t.Fatalf("stale fingerprint returned: %q", got)
	}
}

// fpKey keeps the port and normalises bare hosts.
func TestFPKey(t *testing.T) {
	if got := fpKey("192.168.0.171:443"); got != "192.168.0.171:443" {
		t.Fatalf("fpKey = %q", got)
	}
	if got := fpKey("[::1]:443"); got != "[::1]:443" {
		t.Fatalf("fpKey ipv6 = %q", got)
	}
	if got := fpKey(""); got != "" {
		t.Fatalf("fpKey empty = %q", got)
	}
}
