// ── dns/mdns_windows.go ──────────────────────────────────────
//go:build windows

package dns

import "syscall"

// setMulticastOpts pins the outgoing multicast interface, TTL and loopback on a
// raw socket descriptor. Windows takes a syscall.Handle, which is why this lives
// in its own build-tagged file.
func setMulticastOpts(fd uintptr, ip4 [4]byte) {
	h := syscall.Handle(fd)
	syscall.SetsockoptInet4Addr(h, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, ip4)
	syscall.SetsockoptInt(h, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 255)
	syscall.SetsockoptInt(h, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 1)
}
