package main

// Disconnect lease release: a client that learned a guest MAC (from its
// DHCP DISCOVER / ordinary Ethernet frames) must have that MAC's leases
// removed from BOTH the per-room pool and the shared pool when it goes
// away, so a reconnect is leased afresh instead of pinning the address
// forever. Also pins the oversize-frame cap's existence as a constant the
// hub enforces (the drop itself is exercised over real traffic).

import (
	"net"
	"testing"
)

func TestReleaseLeasesOnDisconnect(t *testing.T) {
	mac := net.HardwareAddr{0x02, 0xee, 0x00, 0x00, 0x00, 0x42}
	other := net.HardwareAddr{0x02, 0xee, 0x00, 0x00, 0x00, 0x43}
	room := &Room{
		SessionId: "lease-test",
		MacToIP:   map[string]net.IP{mac.String(): net.IPv4(192, 168, 4, 7), other.String(): net.IPv4(192, 168, 4, 8)},
		Clients:   make(map[*Client]bool),
	}
	dhcpMutex.Lock()
	globalMacToIP[mac.String()] = net.IPv4(192, 168, 4, 9)
	globalMacToIP[other.String()] = net.IPv4(192, 168, 4, 10)
	dhcpMutex.Unlock()
	defer func() {
		dhcpMutex.Lock()
		delete(globalMacToIP, mac.String())
		delete(globalMacToIP, other.String())
		dhcpMutex.Unlock()
	}()

	c := &Client{}
	c.learnMAC(mac)
	// Learning is idempotent and bounded-copy.
	c.learnMAC(mac)
	if got := len(c.learnedMACs()); got != 1 {
		t.Fatalf("learned MACs = %d, want 1", got)
	}

	released := releaseLeasesForClient(room, c)
	if len(released) != 2 {
		t.Fatalf("released = %v, want room+global entries for %s", released, mac)
	}
	room.Lock()
	_, roomHas := room.MacToIP[mac.String()]
	_, otherKept := room.MacToIP[other.String()]
	room.Unlock()
	if roomHas {
		t.Fatalf("room lease for %s was not released", mac)
	}
	if !otherKept {
		t.Fatalf("another client's room lease was wrongly released")
	}
	dhcpMutex.Lock()
	_, globalHas := globalMacToIP[mac.String()]
	_, otherGlobalKept := globalMacToIP[other.String()]
	dhcpMutex.Unlock()
	if globalHas {
		t.Fatalf("global lease for %s was not released", mac)
	}
	if !otherGlobalKept {
		t.Fatalf("another client's global lease was wrongly released")
	}
	// Second release is a no-op (already gone).
	if again := releaseLeasesForClient(room, c); len(again) != 0 {
		t.Fatalf("second release = %v, want none", again)
	}
	if maxGuestFrameBytes < 2048 {
		t.Fatalf("maxGuestFrameBytes = %d, implausibly small for guest frames", maxGuestFrameBytes)
	}
}

func TestIsolatedSessionAndPoolStart(t *testing.T) {
	for _, id := range []string{"sbc-1234-abcd", "sbc-rp4b-xyz"} {
		if !isIsolatedSession(id) {
			t.Fatalf("%q should be an isolated session", id)
		}
	}
	for _, id := range []string{"", "default", "isolated-1234", "project-1", "sbcx-1"} {
		if isIsolatedSession(id) {
			t.Fatalf("%q must not be an isolated session", id)
		}
	}
	// Distinct first octets for the first rooms, wrapping after 15.
	seen := map[byte]bool{}
	for seq := 0; seq < 15; seq++ {
		v := isolatedPoolStart(seq)
		if seen[v] {
			t.Fatalf("isolatedPoolStart(%d) = %d duplicates an earlier room", seq, v)
		}
		seen[v] = true
	}
	if isolatedPoolStart(15) != isolatedPoolStart(0) {
		t.Fatalf("pool offsets should wrap after 15 rooms")
	}
	// Pool selection: isolated room -> room pool even outside public mode.
	t.Setenv("GATEWAY_MODE", "")
	if !useRoomDHCPPool(&Room{Isolated: true}) {
		t.Fatalf("isolated room must use its own DHCP pool")
	}
	if useRoomDHCPPool(&Room{}) {
		t.Fatalf("plain room must use the shared pool in local mode")
	}
	if useRoomDHCPPool(nil) {
		t.Fatalf("nil room must not use a room pool in local mode")
	}
}
