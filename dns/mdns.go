// ── dns/mdns.go ──────────────────────────────────────────────
// iOS, macOS and Android treat the .local TLD as multicast DNS and never ask
// a unicast resolver for it. A phish domain under .local therefore has to be
// answered over mDNS or phones cannot resolve it at all.
package dns

import (
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	mdnsGroup = "224.0.0.251:5353"
	mdnsTTL   = 30
	qTypeANY  = 255
)

// MDNS answers A queries for the phish domains over multicast DNS.
type MDNS struct {
	domains []string
	ip      net.IP

	conn *net.UDPConn
	grp  *net.UDPAddr
	ifi  *net.Interface
	wg   sync.WaitGroup
}

// NewMDNS builds a responder for every domain in domains.
func NewMDNS(domains []string, ip net.IP) *MDNS {
	return &MDNS{
		domains: normalizeDomains(domains),
		ip:      ip.To4(),
	}
}

// Listen joins the mDNS group.
// Listen joins the mDNS group on the interface holding ip. A box with several
// adapters (VPN, virtual switches) otherwise joins on the wrong one and no
// reply ever leaves the LAN.
func (m *MDNS) Listen() error {
	grp, err := net.ResolveUDPAddr("udp4", mdnsGroup)
	if err != nil {
		return err
	}
	ifi := interfaceFor(m.ip)
	conn, err := net.ListenMulticastUDP("udp4", ifi, grp)
	if err != nil {
		return err
	}
	m.conn = conn
	m.grp = grp
	m.ifi = ifi
	// Without an explicit outgoing interface the kernel picks the default
	// route, which on a box with a VPN or virtual switches is not the LAN,
	// and no reply ever reaches the phone.
	if ifi != nil {
		if rc, err := conn.SyscallConn(); err == nil {
			var ip4 [4]byte
			copy(ip4[:], m.ip.To4())
			rc.Control(func(fd uintptr) {
				setMulticastOpts(fd, ip4)
			})
		}
	}
	return nil
}

// interfaceFor finds the interface whose address is ip.
func interfaceFor(ip net.IP) *net.Interface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, ifi := range ifaces {
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
				c := ifi
				return &c
			}
		}
	}
	return nil
}

// Serve reads queries until Close.
func (m *MDNS) Serve() {
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		buf := make([]byte, maxMsg)
		for {
			n, from, err := m.conn.ReadFromUDP(buf)
			if err != nil {
				// A transient read error must not take the responder down;
				// phones retry mDNS constantly and a dead loop looks exactly
				// like "the domain does not exist".
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				if strings.Contains(err.Error(), "closed") {
					return
				}
				time.Sleep(50 * time.Millisecond)
				continue
			}
			query := append([]byte(nil), buf[:n]...)
			go m.reply(query, from)
		}
	}()
	m.announce()
}

// Close leaves the group.
func (m *MDNS) Close() {
	if m.conn != nil {
		m.conn.Close()
	}
	m.wg.Wait()
}

// announce pushes an unsolicited answer so caches fill before the first query.
func (m *MDNS) announce() {
	for _, d := range m.domains {
		for _, name := range []string{d, "login." + d} {
			if resp := m.build(name, m.ip); resp != nil {
				m.conn.WriteToUDP(resp, m.grp)
			}
		}
	}
}

// reply answers a query when it is for the phish domain. iOS sets the
// unicast-response bit on every query and expects a direct reply; everything
// else is answered to the group.
//
// The QU bit is the top bit of the question CLASS field, not of the flags
// word, and a message is classified as a query by QDCOUNT: a query always
// carries a question, a response does not.
func (m *MDNS) reply(query []byte, from *net.UDPAddr) {
	if len(query) < 12 {
		return
	}
	if binary.BigEndian.Uint16(query[4:6]) == 0 {
		return // no question: a response
	}
	name, qtype, qclass, _, err := parseQuestion(query)
	if err != nil || qclass&0x7fff != qClassIN {
		return
	}
	unicast := qclass&0x8000 != 0
	if !hostMatches(m.domains, name) {
		return
	}
	var resp []byte
	switch qtype {
	case qTypeA:
		resp = m.build(name, m.ip)
	case qTypeAAAA:
		// NODATA, authoritative, so the client stops waiting and falls
		// back to the A answer instead of timing out.
		resp = m.buildEmpty(name)
	case qTypeANY:
		resp = m.build(name, m.ip)
	default:
		return
	}
	if resp == nil {
		return
	}
	if unicast {
		m.conn.WriteToUDP(resp, from)
		return
	}
	m.conn.WriteToUDP(resp, m.grp)
}

// build assembles an authoritative A answer with the cache-flush bit set.
func (m *MDNS) build(name string, ip net.IP) []byte {
	if ip == nil {
		return nil
	}
	resp := m.header(name, 1)
	resp = append(resp, 0, qTypeA, 0x80, qClassIN) // cache-flush
	resp = append(resp, 0, 0, 0, mdnsTTL)
	resp = append(resp, 0, 4)
	resp = append(resp, ip...)
	return resp
}

// buildEmpty is an authoritative NODATA reply: the question, no answers.
func (m *MDNS) buildEmpty(name string) []byte {
	return m.header(name, 0)
}

// header writes the mDNS preamble and the question, leaving the answer count
// to the caller.
func (m *MDNS) header(name string, answers int) []byte {
	resp := make([]byte, 0, 12+len(name)+24)
	resp = append(resp, 0, 0)       // ID 0 for mDNS
	resp = append(resp, 0x84, 0x00) // QR | AA
	resp = append(resp, 0, 1)       // QDCOUNT
	resp = append(resp, 0, byte(answers))
	resp = append(resp, 0, 0, 0, 0) // NSCOUNT, ARCOUNT
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" || len(label) > 63 {
			continue
		}
		resp = append(resp, byte(len(label)))
		resp = append(resp, label...)
	}
	resp = append(resp, 0, 0, qTypeA, 0, qClassIN)
	return resp
}
