// ── dns/mdns_unix.go ─────────────────────────────────────────
//go:build linux || darwin || freebsd || netbsd || openbsd

package dns

import "syscall"

// setMulticastOpts pins the outgoing multicast interface, TTL and loopback on a
// raw socket descriptor. On the BSD family the descriptor is a plain int, so
// the syscall wrappers take it directly.
func setMulticastOpts(fd uintptr, ip4 [4]byte) {
	syscall.SetsockoptInet4Addr(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, ip4)
	syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 255)
	syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 1)
}
