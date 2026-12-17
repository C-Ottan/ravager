// ── dns/server.go ────────────────────────────────────────────
// A tiny resolver that answers A records for the phish domain with the box's
// LAN address and forwards everything else upstream. Phones have no hosts
// file, so without this the lure only resolves on the machine running it.
package dns

import (
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	qTypeA    = 1
	qTypeAAAA = 28
	qClassIN  = 1

	upstreamAddr = "1.1.1.1:53"
	upstreamWait = 4 * time.Second
	maxMsg       = 4096
)

var errShort = errors.New("dns: message too short")

// Server answers for a set of domains and forwards the rest.
type Server struct {
	domains []string
	ip      net.IP
	ttl     uint32

	udp *net.UDPConn
	tcp net.Listener
	wg  sync.WaitGroup
}

// New builds a server. domains are the phish domains, one per campaign; ip is
// the address every name under any of them resolves to.
func New(domains []string, ip net.IP, ttl uint32) *Server {
	return &Server{
		domains: normalizeDomains(domains),
		ip:      ip.To4(),
		ttl:     ttl,
	}
}

// normalizeDomains lowercases, trims the trailing dot and drops empties and
// duplicates. An empty list means the server answers for nothing.
func normalizeDomains(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, d := range in {
		d = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(d, ".")))
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}

// hostMatches reports whether name is one of domains or sits under one.
func hostMatches(domains []string, name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, d := range domains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

// Listen binds UDP and TCP on addr.
func (s *Server) Listen(addr string) error {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	uc, err := net.ListenUDP("udp", ua)
	if err != nil {
		return err
	}
	s.udp = uc

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		uc.Close()
		return err
	}
	s.tcp = ln
	return nil
}

// Serve runs both listeners until Close.
func (s *Server) Serve() {
	s.wg.Add(2)
	go s.serveUDP()
	go s.serveTCP()
}

// Close stops both listeners and waits for the loops to drain.
func (s *Server) Close() {
	if s.udp != nil {
		s.udp.Close()
	}
	if s.tcp != nil {
		s.tcp.Close()
	}
	s.wg.Wait()
}

func (s *Server) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, maxMsg)
	for {
		n, from, err := s.udp.ReadFromUDP(buf)
		if err != nil {
			return
		}
		query := append([]byte(nil), buf[:n]...)
		go func() {
			if resp := s.handle(query); resp != nil {
				s.udp.WriteToUDP(resp, from)
			}
		}()
	}
}

func (s *Server) serveTCP() {
	defer s.wg.Done()
	for {
		conn, err := s.tcp.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(upstreamWait))
			var hdr [2]byte
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(hdr[:]))
			if n == 0 || n > maxMsg {
				return
			}
			query := make([]byte, n)
			if _, err := io.ReadFull(conn, query); err != nil {
				return
			}
			resp := s.handle(query)
			if resp == nil {
				return
			}
			out := make([]byte, 2+len(resp))
			binary.BigEndian.PutUint16(out, uint16(len(resp)))
			copy(out[2:], resp)
			conn.Write(out)
		}()
	}
}

// handle answers locally when the name is under the phish domain, otherwise
// relays the query upstream. A nil return means "drop".
func (s *Server) handle(query []byte) []byte {
	name, qtype, qclass, end, err := parseQuestion(query)
	if err != nil {
		return nil
	}
	if qclass == qClassIN && s.matches(name) {
		return s.build(query, end, qtype)
	}
	return forward(query)
}

func (s *Server) matches(name string) bool {
	return hostMatches(s.domains, name)
}

// build assembles a reply for the question ending at end. AAAA gets a NODATA
// answer so the client falls back to A immediately instead of waiting.
func (s *Server) build(query []byte, end int, qtype uint16) []byte {
	if len(query) < 12 || end > len(query) {
		return nil
	}
	answer := qtype == qTypeA

	resp := make([]byte, 0, 12+end-12+16)
	resp = append(resp, query[0], query[1]) // ID
	flags := binary.BigEndian.Uint16(query[2:4])
	flags = 0x8000 | 0x0400 | (flags & 0x0100) // QR | AA | copy RD
	resp = append(resp, byte(flags>>8), byte(flags))
	resp = append(resp, 0, 1) // QDCOUNT
	if answer {
		resp = append(resp, 0, 1)
	} else {
		resp = append(resp, 0, 0)
	}
	resp = append(resp, 0, 0, 0, 0) // NSCOUNT, ARCOUNT
	resp = append(resp, query[12:end]...)
	if !answer {
		return resp
	}
	resp = append(resp, 0xc0, 0x0c) // name pointer to the question
	resp = append(resp, 0, qTypeA, 0, qClassIN)
	resp = append(resp, byte(s.ttl>>24), byte(s.ttl>>16), byte(s.ttl>>8), byte(s.ttl))
	resp = append(resp, 0, 4)
	resp = append(resp, s.ip...)
	return resp
}

// parseQuestion reads the first question and returns the offset just past it.
func parseQuestion(msg []byte) (string, uint16, uint16, int, error) {
	if len(msg) < 12 {
		return "", 0, 0, 0, errShort
	}
	off := 12
	var sb strings.Builder
	for {
		if off >= len(msg) {
			return "", 0, 0, 0, errShort
		}
		l := int(msg[off])
		off++
		if l == 0 {
			break
		}
		if l&0xc0 != 0 {
			// Compression pointer inside a question is legal but rare.
			if off >= len(msg) {
				return "", 0, 0, 0, errShort
			}
			ptr := int(binary.BigEndian.Uint16(msg[off-1:]) & 0x3fff)
			off++
			for ptr < len(msg) {
				pl := int(msg[ptr])
				ptr++
				if pl == 0 || pl&0xc0 != 0 {
					break
				}
				if ptr+pl > len(msg) {
					break
				}
				sb.Write(msg[ptr : ptr+pl])
				sb.WriteByte('.')
				ptr += pl
			}
			break
		}
		if off+l > len(msg) {
			return "", 0, 0, 0, errShort
		}
		sb.Write(msg[off : off+l])
		sb.WriteByte('.')
		off += l
	}
	if off+4 > len(msg) {
		return "", 0, 0, 0, errShort
	}
	qtype := binary.BigEndian.Uint16(msg[off:])
	qclass := binary.BigEndian.Uint16(msg[off+2:])
	return strings.TrimSuffix(sb.String(), "."), qtype, qclass, off + 4, nil
}

// forward relays a query to the upstream resolver and returns its raw reply.
func forward(query []byte) []byte {
	conn, err := net.DialTimeout("udp", upstreamAddr, upstreamWait)
	if err != nil {
		log.Printf("[dns] upstream dial: %v", err)
		return nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(upstreamWait))
	if _, err := conn.Write(query); err != nil {
		return nil
	}
	buf := make([]byte, maxMsg)
	n, err := conn.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}
