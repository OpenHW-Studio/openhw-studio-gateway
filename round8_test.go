package main

// Round-8 regressions (worker O live-cell finding + L audit):
//
//  1. UDP-forward room binding was keyed by board IP string only, so an
//     isolated sbc- room's DHCP lease for (say) 192.168.4.2 overwrote the
//     shared-pool listener's room binding — host UDP frames for the shared
//     guest were injected into the isolated room's VN pipe (wrong room).
//     The binding must be scoped per (room-domain, IP): shared-pool
//     guests keep the historical one-listener-per-IP behaviour, while
//     each isolated (room-pool) room gets its OWN listener/port bound to
//     its own room, and refreshing one scope never touches another.
//
//  2. Guest-originated frames between 1515 B (Ethernet max on the
//     advertised 1500-byte MTU) and the 16384-byte WebSocket cap were fed
//     verbatim to the VN pipe AND broadcast to room peers. A crafted
//     >MTU Ethernet frame is never well-formed on these links (no
//     jumbo/VLAN/TSO path exists on this hub; a guest that wants >MTU
//     fragments at the IP layer itself, one <=MTU frame per fragment),
//     so the hub now drops it at ingress (after the vsta snooper, which
//     claims the raw 802.11/EPWF paths first) with a log + counter.
//     ESP-NOW magic frames stay exempt (raw medium broadcast, never VN).
//
// The fragmented-datagram test drives the NEW per-room listener path with
// a >MTU host datagram and proves at the gateway level that the emitted
// IPv4 fragments reassemble byte-identically (shared MF/ID, contiguous
// 8-byte-aligned offsets, per-fragment header checksums, UDP checksum
// over the reassembled datagram) — the properties any RFC 791 stack
// needs. It simulates reassembly in the test; live lwIP-guest reassembly
// in a pico/esp cell remains unverified (out of this tree's reach).

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

var (
	r8SharedMAC = net.HardwareAddr{0x02, 0xee, 0x08, 0x00, 0x00, 0x01}
	r8IsoMAC    = net.HardwareAddr{0x02, 0xee, 0x08, 0x00, 0x00, 0x02}
	r8SenderMAC = net.HardwareAddr{0x02, 0xee, 0x08, 0x00, 0x00, 0x03}
)

// r8WaitText consumes messages until a text message with prefix arrives.
func r8WaitText(t *testing.T, ch chan apyMsg, prefix string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case m := <-ch:
			if m.mt == websocket.TextMessage && strings.HasPrefix(string(m.msg), prefix) {
				return string(m.msg)
			}
		case <-time.After(time.Until(deadline)):
			t.Fatalf("timed out waiting for %q text", prefix)
		}
	}
	t.Fatalf("timed out waiting for %q text", prefix)
	return ""
}

func r8ParseForwardPort(t *testing.T, msg string) int {
	t.Helper()
	// UDP_FORWARD:127.0.0.1:<port>
	i := strings.LastIndex(msg, ":")
	if i < 0 {
		t.Fatalf("bad forward message %q", msg)
	}
	p, err := strconv.Atoi(msg[i+1:])
	if err != nil || p <= 0 {
		t.Fatalf("bad forward port in %q: %v", msg, err)
	}
	return p
}

func r8SendHostUDP(t *testing.T, port int, payload []byte) {
	t.Helper()
	c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
}

func r8ExpectPipeFrame(t *testing.T, what string, h *apyHarness, marker string) []byte {
	t.Helper()
	select {
	case f := <-h.vn:
		if !bytes.Contains(f, []byte(marker)) {
			t.Fatalf("%s: VN pipe frame does not carry marker %q (len=%d)", what, marker, len(f))
		}
		return f
	case <-time.After(3 * time.Second):
		t.Fatalf("%s: no frame arrived on the expected room pipe", what)
	}
	return nil
}

func r8ExpectPipeSilent(t *testing.T, what string, h *apyHarness, d time.Duration) {
	t.Helper()
	select {
	case f := <-h.vn:
		t.Fatalf("%s: frame leaked to the wrong room pipe (len=%d)", what, len(f))
	case <-time.After(d):
	}
}

type r8MixedSetup struct {
	sharedH    *apyHarness
	isoH       *apyHarness
	sharedIP   string
	sharedPort int
	isoPort    int
}

// setupMixedUDPFwd leases the SAME IP string in the shared pool and in an
// isolated sbc- room (the collision from the round-7 live cell) and
// returns both rooms' UDP-forward ports.
func setupMixedUDPFwd(t *testing.T) r8MixedSetup {
	t.Helper()
	t.Setenv("GATEWAY_MODE", "")

	sharedH := newAPYHarness(t, "round8-shared")
	isoH := newAPYHarness(t, "sbc-round8-iso")
	isoH.room.Lock()
	isoH.room.Isolated = true
	isoH.room.Unlock()

	sharedC, sharedCh := sharedH.apyDial(t)
	if err := sharedC.WriteMessage(websocket.BinaryMessage, apyDHCPFrame(r8SharedMAC)); err != nil {
		t.Fatal(err)
	}
	boardIPMsg := r8WaitText(t, sharedCh, "BOARD_IP:", 5*time.Second)
	sharedIP := strings.TrimPrefix(boardIPMsg, "BOARD_IP:")
	sharedPort := r8ParseForwardPort(t, r8WaitText(t, sharedCh, "UDP_FORWARD:", 5*time.Second))

	// Seed the isolated room's pool to hand out the same IP string.
	parts := strings.Split(sharedIP, ".")
	octet, err := strconv.Atoi(parts[len(parts)-1])
	if err != nil {
		t.Fatalf("bad shared board IP %q", sharedIP)
	}
	isoH.room.Lock()
	isoH.room.NextIP = byte(octet)
	isoH.room.Unlock()

	isoC, isoCh := isoH.apyDial(t)
	if err := isoC.WriteMessage(websocket.BinaryMessage, apyDHCPFrame(r8IsoMAC)); err != nil {
		t.Fatal(err)
	}
	isoIP := strings.TrimPrefix(r8WaitText(t, isoCh, "BOARD_IP:", 5*time.Second), "BOARD_IP:")
	if isoIP != sharedIP {
		t.Fatalf("setup: isolated lease %s != shared lease %s (collision not reproduced)", isoIP, sharedIP)
	}
	isoPort := r8ParseForwardPort(t, r8WaitText(t, isoCh, "UDP_FORWARD:", 5*time.Second))
	if isoPort == sharedPort {
		t.Fatalf("setup: isolated room shares the shared-pool UDP port %d (binding collision)", sharedPort)
	}
	return r8MixedSetup{sharedH: sharedH, isoH: isoH, sharedIP: sharedIP, sharedPort: sharedPort, isoPort: isoPort}
}

func TestUDPFwdRoomBindingMixedSharedAndIsolated(t *testing.T) {
	s := setupMixedUDPFwd(t)

	// Host datagram to the SHARED guest's port must land on the shared
	// room's pipe only — the isolated lease for the same IP string must
	// not have stolen the binding (round-7 live-cell bug).
	r8SendHostUDP(t, s.sharedPort, []byte("round8-to-shared-guest"))
	r8ExpectPipeFrame(t, "shared forward", s.sharedH, "round8-to-shared-guest")
	r8ExpectPipeSilent(t, "shared forward must not reach isolated room", s.isoH, 300*time.Millisecond)

	// And the isolated room's own forward reaches its own pipe only.
	r8SendHostUDP(t, s.isoPort, []byte("round8-to-isolated-guest"))
	r8ExpectPipeFrame(t, "isolated forward", s.isoH, "round8-to-isolated-guest")
	r8ExpectPipeSilent(t, "isolated forward must not reach shared room", s.sharedH, 300*time.Millisecond)
}

// TestUDPFwdIsolatedRoomFragmentsReassemble feeds a >MTU host datagram to
// the isolated room's OWN listener and proves the emitted IPv4 fragments
// (on the isolated room's pipe only) are RFC 791-reassemblable: shared
// ID, MF set except on the last fragment, contiguous 8-byte-aligned
// offsets, valid header checksums, and a UDP checksum that verifies over
// the reassembled datagram. This is gateway-level reassembly proof; a
// live lwIP guest reassembling it remains unverified (needs pico/esp
// trees, out of scope here).
func TestUDPFwdIsolatedRoomFragmentsReassemble(t *testing.T) {
	s := setupMixedUDPFwd(t)

	payload := udpFwdPattern(3000)
	r8SendHostUDP(t, s.isoPort, payload)

	const wantFrags = 3 // ceil((8+3000)/1480)
	var frags []udpFwdFrag
	for i := 0; i < wantFrags; i++ {
		select {
		case f := <-s.isoH.vn:
			if len(f) > 1514 {
				t.Fatalf("frag %d frame = %d B > 1514 (over the 1500 MTU)", i, len(f))
			}
			if !bytes.Equal(f[0:6], []byte(r8IsoMAC)) {
				t.Fatalf("frag %d dst MAC = %x, want isolated guest %s", i, f[0:6], r8IsoMAC)
			}
			frags = append(frags, parseIPv4Frag(t, f))
		case <-time.After(3 * time.Second):
			t.Fatalf("frag %d/%d never arrived on the isolated pipe", i+1, wantFrags)
		}
	}
	d := reassembleUDP(t, frags) // asserts MF/offset/ID/contiguity
	if !bytes.Equal(d[8:], payload) {
		t.Fatalf("reassembled payload differs from the %d B host datagram", len(payload))
	}
	if !frags[0].dst.Equal(net.ParseIP(s.sharedIP)) {
		t.Fatalf("frag dst IP = %s, want leased %s", frags[0].dst, s.sharedIP)
	}
	verifyUDPChecksum(t, frags[0].src, frags[0].dst, d)
	r8ExpectPipeSilent(t, "isolated fragments must not reach shared room", s.sharedH, 300*time.Millisecond)
	fmt.Printf("round8 isolated UDP-forward: %d B host datagram -> %d IPv4 fragments on the isolated pipe, reassembled byte-identical\n", len(payload), len(frags))
}

// TestOversizeGuestEthernetFrameDroppedAtHubIngress drives the real
// handleClient loop: a >1514-byte Ethernet frame from a guest must be
// dropped (not fed to VN, not broadcast to peers), a frame at exactly
// 1514 B must flow, and the raw medium paths that share this hub
// (ESP-NOW magic, EPWF 802.11 beacons claimed by snoopVStaRaw BEFORE the
// filter point) must not be MTU-filtered.
func TestOversizeGuestEthernetFrameDroppedAtHubIngress(t *testing.T) {
	h := newAPYHarness(t, "round8-oversize")
	a, aCh := h.apyDial(t)
	_, bCh := h.apyDial(t)

	ipv4FrameOfLen := func(total int) []byte {
		payload := bytes.Repeat([]byte("R8"), (total-42+1)/2+1)[:total-42]
		return apyIPv4UDP(tGwMAC, r8SenderMAC, apyIP4(192, 168, 4, 50), apyIP4(192, 168, 4, 1), 12345, 80, payload)
	}

	// Legal frame flows to both VN and peer (sanity: harness wiring).
	gen := ipv4FrameOfLen(1514)
	if err := a.WriteMessage(websocket.BinaryMessage, gen); err != nil {
		t.Fatal(err)
	}
	select {
	case f := <-h.vn:
		if !bytes.Equal(f, gen) {
			t.Fatalf("1514 B legal frame: VN got %d bytes, want verbatim", len(f))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("1514 B legal frame never reached VN")
	}
	apyNextBinary(t, bCh, "", 2*time.Second)

	dropsBefore := atomic.LoadUint64(&guestOversizeFrameDrops)

	// Over-MTU Ethernet frames (1515 B and 2000 B): dropped at ingress —
	// neither the VN pipe nor the peer may see them.
	for _, total := range []int{1515, 2000} {
		big := ipv4FrameOfLen(total)
		if len(big) != total {
			t.Fatalf("builder: frame = %d B, want %d", len(big), total)
		}
		if err := a.WriteMessage(websocket.BinaryMessage, big); err != nil {
			t.Fatal(err)
		}
		apyAssertSilent(t, fmt.Sprintf("%d B guest Ethernet frame must not be relayed to peers", total), bCh, 400*time.Millisecond)
		apyAssertNoVN(t, h, 200*time.Millisecond)
	}

	if got := atomic.LoadUint64(&guestOversizeFrameDrops); got != dropsBefore+2 {
		t.Fatalf("oversize drop counter = %d, want %d (one per dropped frame)", got, dropsBefore+2)
	}

	// ESP-NOW magic frames are raw-medium broadcast, not Ethernet: a
	// 2000 B ESP-NOW frame still broadcasts to peers and never feeds VN.
	espnow := make([]byte, 2000)
	copy(espnow[0:4], []byte{0xE5, 0x50, 0x4E, 0x57})
	binary.BigEndian.PutUint16(espnow[12:14], 0x1234) // not a learned ethertype
	copy(espnow[1900:], []byte("round8-espnow-tail"))
	if err := a.WriteMessage(websocket.BinaryMessage, espnow); err != nil {
		t.Fatal(err)
	}
	got := apyNextBinary(t, bCh, "round8-espnow-tail", 2*time.Second)
	if len(got) != 2000 || got[0] != 0xE5 {
		t.Fatalf("ESP-NOW relay mangled: len=%d first=%#x", len(got), got[0])
	}
	apyAssertNoVN(t, h, 200*time.Millisecond)

	// EPWF 802.11 beacons are claimed by snoopVStaRaw before the filter
	// point: even a >1514 B beacon is delivered (stripped) to peers.
	epwf := make([]byte, 4+1996)
	copy(epwf[0:4], []byte("EPWF"))
	epwf[4] = 0x80 // beacon subtype
	copy(epwf[len(epwf)-len("round8-beacon-tail"):], []byte("round8-beacon-tail"))
	if err := a.WriteMessage(websocket.BinaryMessage, epwf); err != nil {
		t.Fatal(err)
	}
	got = apyNextBinary(t, bCh, "round8-beacon-tail", 2*time.Second)
	if len(got) != 1996 || got[0] != 0x80 {
		t.Fatalf("EPWF beacon relay mangled: len=%d first=%#x", len(got), got[0])
	}
	apyAssertNoVN(t, h, 200*time.Millisecond)

	// The exempt raw-medium paths must not have counted as drops.
	if got := atomic.LoadUint64(&guestOversizeFrameDrops); got != dropsBefore+2 {
		t.Fatalf("ESP-NOW/EPWF frames counted as oversize drops (counter=%d, want %d)", got, dropsBefore+2)
	}

	// Drops are non-fatal: legal traffic still flows after them.
	if err := a.WriteMessage(websocket.BinaryMessage, gen); err != nil {
		t.Fatal(err)
	}
	apyNextBinary(t, bCh, "", 2*time.Second)
	select {
	case <-h.vn:
	case <-time.After(2 * time.Second):
		t.Fatal("legal frame after drops never reached VN")
	}
	_ = aCh
}

// TestUDPFwdKeyScopes pins the (scope, IP) keying directly: shared-pool
// rooms (any SessionId, not isolated) collapse to the one shared scope,
// each isolated room-pool room gets its own scope, and public mode
// scopes every room by SessionId (its lease branch is room-pool too).
func TestUDPFwdKeyScopes(t *testing.T) {
	t.Setenv("GATEWAY_MODE", "")
	const ip = "192.168.4.2"
	sharedA := &Room{SessionId: "room-a"}
	sharedB := &Room{SessionId: "room-b"}
	isoA := &Room{SessionId: "sbc-a", Isolated: true}
	isoB := &Room{SessionId: "sbc-b", Isolated: true}

	if udpFwdKey(nil, ip) != udpFwdSharedKey(ip) ||
		udpFwdKey(sharedA, ip) != udpFwdSharedKey(ip) ||
		udpFwdKey(sharedB, ip) != udpFwdSharedKey(ip) {
		t.Fatalf("shared rooms must share one scope: nil=%q a=%q b=%q", udpFwdKey(nil, ip), udpFwdKey(sharedA, ip), udpFwdKey(sharedB, ip))
	}
	if udpFwdKey(isoA, ip) == udpFwdSharedKey(ip) || udpFwdKey(isoA, ip) == udpFwdKey(isoB, ip) {
		t.Fatalf("isolated scopes must be distinct from shared and each other: a=%q b=%q", udpFwdKey(isoA, ip), udpFwdKey(isoB, ip))
	}
	if udpFwdKey(isoA, ip) != udpFwdKey(isoA, ip) || udpFwdKey(isoA, "192.168.4.3") == udpFwdKey(isoA, ip) {
		t.Fatal("same-room key must be stable per IP and distinct across IPs")
	}
	// A same-SessionId room object after recreation reuses the scope
	// (its listener was closed when the prior room emptied; a fresh
	// ensure rebinds instead of inheriting a dead pipe).
	if udpFwdKey(&Room{SessionId: "sbc-a", Isolated: true}, ip) != udpFwdKey(isoA, ip) {
		t.Fatal("recreated isolated room must reuse its SessionId scope")
	}

	t.Setenv("GATEWAY_MODE", "public")
	if udpFwdKey(sharedA, ip) == udpFwdSharedKey(ip) || udpFwdKey(sharedA, ip) == udpFwdKey(sharedB, ip) {
		t.Fatal("public mode: every room is room-pool and must be SessionId-scoped")
	}
}
