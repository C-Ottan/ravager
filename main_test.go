package main

import (
	"net"
	"testing"
)

func addr(ip string, ones int) ifaceAddr {
	return ifaceAddr{ip: net.ParseIP(ip).To4(), ones: ones}
}

// A VPN client hands out a /32 host route and takes the default route. Picking
// it means the phish domain resolves to an address no phone can reach.
func TestChooseLANIPIgnoresVPNHostRoute(t *testing.T) {
	got := chooseLANIP([]ifaceAddr{
		addr("10.7.0.103", 32),    // UrbanVPN
		addr("100.80.218.77", 32), // Tailscale
		addr("192.168.0.171", 24), // Wi-Fi
	})
	if !got.Equal(net.ParseIP("192.168.0.171")) {
		t.Fatalf("got %s, want the Wi-Fi address", got)
	}
}

func TestChooseLANIPPrefersRealSubnet(t *testing.T) {
	got := chooseLANIP([]ifaceAddr{
		addr("192.168.56.1", 24),  // VMware
		addr("172.19.64.1", 20),   // WSL
		addr("192.168.0.171", 24), // Wi-Fi
	})
	if !got.Equal(net.ParseIP("192.168.0.171")) {
		t.Fatalf("got %s", got)
	}
}

func TestChooseLANIPNoCandidates(t *testing.T) {
	if got := chooseLANIP(nil); got != nil {
		t.Fatalf("got %s, want nil", got)
	}
}

func TestVirtualIface(t *testing.T) {
	for _, n := range []string{"Tailscale", "UrbanVPN", "vEthernet (WSL)", "VMware Network Adapter VMnet8", "Bluetooth Network Connection"} {
		if !virtualIface(n) {
			t.Fatalf("%s should be virtual", n)
		}
	}
	for _, n := range []string{"Wi-Fi", "Ethernet", "Ethernet 2"} {
		if virtualIface(n) {
			t.Fatalf("%s should not be virtual", n)
		}
	}
}
