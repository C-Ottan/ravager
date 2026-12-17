package dns

import (
	"encoding/binary"
	"net"
	"testing"
)

// buildQuery assembles a minimal A query for name.
func buildQuery(name string, qtype uint16) []byte {
	msg := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range splitLabels(name) {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0, byte(qtype>>8), byte(qtype), 0, 1)
	return msg
}

func splitLabels(name string) []string {
	var out []string
	cur := ""
	for _, c := range name {
		if c == '.' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(c)
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func newTestServer() *Server {
	return New([]string{"test.local"}, net.ParseIP("192.168.0.171"), 30)
}

func TestAnswersPhishDomain(t *testing.T) {
	s := newTestServer()
	q := buildQuery("login.test.local", qTypeA)
	resp := s.build(q, len(q), qTypeA)
	if resp == nil {
		t.Fatal("no response")
	}
	if got := binary.BigEndian.Uint16(resp[6:8]); got != 1 {
		t.Fatalf("ANCOUNT = %d, want 1", got)
	}
	if ip := net.IP(resp[len(resp)-4:]); !ip.Equal(net.ParseIP("192.168.0.171")) {
		t.Fatalf("answer = %s, want 192.168.0.171", ip)
	}
}

func TestBareDomainAnswers(t *testing.T) {
	s := newTestServer()
	if !s.matches("test.local") {
		t.Fatal("bare domain should match")
	}
	if !s.matches("a.b.test.local") {
		t.Fatal("deep subdomain should match")
	}
	if s.matches("nottest.local") {
		t.Fatal("sibling domain should not match")
	}
}

func TestAAAAIsNodata(t *testing.T) {
	s := newTestServer()
	q := buildQuery("login.test.local", qTypeAAAA)
	resp := s.build(q, len(q), qTypeAAAA)
	if resp == nil {
		t.Fatal("no response")
	}
	if got := binary.BigEndian.Uint16(resp[6:8]); got != 0 {
		t.Fatalf("ANCOUNT = %d, want 0 for AAAA", got)
	}
}

func TestForeignNameGoesUpstream(t *testing.T) {
	s := newTestServer()
	if s.matches("example.com") {
		t.Fatal("foreign name matched the phish domain")
	}
}
