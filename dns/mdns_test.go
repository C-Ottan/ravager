package dns

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func deadline() time.Time { return time.Now().Add(2 * time.Second) }

// setUnicast raises the QU bit on the question class, the way iOS does.
func setUnicast(t *testing.T, q []byte) {
	t.Helper()
	if len(q) < 2 {
		t.Fatal("query too short")
	}
	binary.BigEndian.PutUint16(q[len(q)-2:], 0x8001)
}

// localAddr is the address a unicast reply must be sent to so the test socket
// receives it.
func localAddr(t *testing.T, conn *net.UDPConn) *net.UDPAddr {
	t.Helper()
	a, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatal("no local addr")
	}
	// The socket is bound to the wildcard, which is not a routable
	// destination, so reply to loopback on the same port.
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: a.Port}
}

func newTestMDNS() *MDNS {
	return NewMDNS([]string{"test.local"}, net.ParseIP("192.168.0.171"))
}

// iOS sets the unicast-response bit in the question class. A responder that
// looks for it in the flags word, or that classifies on QR, drops every iOS
// query.
func TestMDNSAnswersUnicastBitQuery(t *testing.T) {
	m := newTestMDNS()
	q := buildQuery("login.test.local", qTypeA)
	setUnicast(t, q)

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	m.conn = conn
	m.grp = &net.UDPAddr{IP: net.ParseIP("224.0.0.251"), Port: 5353}

	m.reply(q, localAddr(t, conn))

	buf := make([]byte, 512)
	conn.SetReadDeadline(deadline())
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("no reply to a QU query: %v", err)
	}
	if got := binary.BigEndian.Uint16(buf[6:8]); got != 1 {
		t.Fatalf("ANCOUNT = %d, want 1", got)
	}
	if ip := net.IP(buf[n-4 : n]); !ip.Equal(net.ParseIP("192.168.0.171")) {
		t.Fatalf("answer = %s", ip)
	}
}

// AAAA must be authoritative NODATA so the client falls back immediately.
func TestMDNSAAAAIsNodata(t *testing.T) {
	m := newTestMDNS()
	q := buildQuery("login.test.local", qTypeAAAA)
	setUnicast(t, q)

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	m.conn = conn
	m.grp = &net.UDPAddr{IP: net.ParseIP("224.0.0.251"), Port: 5353}

	m.reply(q, localAddr(t, conn))

	buf := make([]byte, 512)
	conn.SetReadDeadline(deadline())
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("no reply: %v", err)
	}
	if got := binary.BigEndian.Uint16(buf[6:8]); got != 0 {
		t.Fatalf("ANCOUNT = %d, want 0", got)
	}
	if n < 12 {
		t.Fatalf("reply too short: %d", n)
	}
}

// A response (no question) must not be answered again.
func TestMDNSIgnoresResponses(t *testing.T) {
	m := newTestMDNS()
	resp := m.build("login.test.local", net.ParseIP("192.168.0.171"))

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	m.conn = conn
	m.grp = &net.UDPAddr{IP: net.ParseIP("224.0.0.251"), Port: 5353}

	m.reply(resp, &net.UDPAddr{IP: net.ParseIP("192.168.0.171"), Port: 5353})

	buf := make([]byte, 512)
	conn.SetReadDeadline(deadline())
	if _, _, err := conn.ReadFromUDP(buf); err == nil {
		t.Fatal("answered a response")
	}
}
