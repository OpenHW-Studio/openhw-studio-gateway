package main

// Hub-level tests for the claimed-AP yield (see hub.go), scoped to the
// claiming client: when a room has an AP owner (room.APOwnerSet), the
// gateway must (a) NOT serve DHCP to the OWNER's connection — the
// DISCOVER is broadcast to room peers only so the guest AP's own DHCP
// server leases its relayed station — while foreign clients still get
// gateway leases (silently, never broadcast to the AP: no duplicate
// offers); and (b) NOT feed AP-owned frames to gVisor (owner-conn
// frames, frames touching the owner's learned MACs, frames sourcing
// .1 — gVisor owns the same .1 in that room and RSTs the guest's HTTP
// connections), while foreign frames still feed the VN. Disconnecting
// the owner clears the scope. Unclaimed rooms keep the old behaviour
// byte-for-byte: gateway DHCP OFFER + VN feed + room broadcast.
//
// These tests drive the REAL handleClient loop over WebSockets with a
// hand-built Room whose VN pipe is a loopback TCP pair drained by the
// test, so "fed to VN" is observed on the pipe, not assumed.

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// --- frame builders (hand-rolled, like icmpv6_test.go) ---

func apyIP4(a, b, c, d byte) net.IP { return net.IPv4(a, b, c, d) }

var (
	apyAPMAC      = net.HardwareAddr{0x02, 0xaa, 0x00, 0x00, 0x00, 0x01}
	apyStationMAC = net.HardwareAddr{0x02, 0xaa, 0x00, 0x00, 0x00, 0x02}
	apyExtraMAC   = net.HardwareAddr{0x02, 0xaa, 0x00, 0x00, 0x00, 0x03}
	apyForeignMAC = net.HardwareAddr{0x02, 0xaa, 0x00, 0x00, 0x00, 0x63}
	apyBcastMAC   = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
)

// apyARPClaim is an ARP reply whose SENDER protocol address is .4.1 —
// the frame hub.go learns a guest soft AP from.
func apyARPClaim() []byte {
	f := make([]byte, 42)
	// dst = gateway MAC (5a:94:..): a dst whose first byte has &0x0C==0
	// and second byte 0 would be claimed as raw 802.11 by snoopVStaRaw
	// before Ethernet parsing — 0x5a/0x94 avoids that alias entirely.
	copy(f[0:], tGwMAC)
	copy(f[6:], apyAPMAC)
	binary.BigEndian.PutUint16(f[12:], 0x0806)
	binary.BigEndian.PutUint16(f[14:], 1)      // htype ethernet
	binary.BigEndian.PutUint16(f[16:], 0x0800) // ptype IPv4
	f[18], f[19] = 6, 4
	binary.BigEndian.PutUint16(f[20:], 2) // reply
	copy(f[22:], apyAPMAC)
	copy(f[28:], apyIP4(192, 168, 4, 1).To4()) // net.IPv4 is 16-byte; ARP fields are 4
	copy(f[32:], apyStationMAC)
	copy(f[38:], apyIP4(192, 168, 4, 50).To4())
	return f
}

func apyIP4Checksum(hdr []byte) uint16 {
	s := uint32(0)
	for i := 0; i+1 < len(hdr); i += 2 {
		s += uint32(hdr[i])<<8 | uint32(hdr[i+1])
	}
	for s>>16 != 0 {
		s = (s & 0xFFFF) + (s >> 16)
	}
	return uint16(^s)
}

// apyIPv4UDP wraps payload in Eth/IPv4/UDP with a zero UDP checksum
// (valid for IPv4; gopacket and the DHCP hook don't verify it).
func apyIPv4UDP(dstMAC, srcMAC net.HardwareAddr, srcIP, dstIP net.IP, sport, dport uint16, payload []byte) []byte {
	f := make([]byte, 14+20+8+len(payload))
	copy(f[0:], dstMAC)
	copy(f[6:], srcMAC)
	binary.BigEndian.PutUint16(f[12:], 0x0800)
	ip := f[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+8+len(payload)))
	binary.BigEndian.PutUint16(ip[4:], 0x1234)
	binary.BigEndian.PutUint16(ip[6:], 0x4000)
	ip[8] = 64
	ip[9] = 17
	copy(ip[12:], srcIP.To4())
	copy(ip[16:], dstIP.To4())
	binary.BigEndian.PutUint16(ip[10:], apyIP4Checksum(ip[:20]))
	udp := ip[20:]
	binary.BigEndian.PutUint16(udp[0:], sport)
	binary.BigEndian.PutUint16(udp[2:], dport)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(payload)))
	copy(udp[8:], payload)
	return f
}

// apyDHCPDiscover builds a minimal BOOTP/DHCP DISCOVER (option 53 = 1).
// flags bit 0x8000 = broadcast reply expected, as real stations send.
func apyDHCPDiscover(srcMAC net.HardwareAddr) []byte {
	p := make([]byte, 240)
	p[0] = 1 // bootrequest
	p[1] = 1 // htype ethernet
	p[2] = 6 // hlen
	binary.BigEndian.PutUint32(p[4:], 0xDEADBEEF)
	binary.BigEndian.PutUint16(p[10:], 0x8000)
	copy(p[28:], srcMAC) // chaddr
	copy(p[236:], []byte{99, 130, 83, 99})
	// Options follow the 4-byte magic cookie at offset 240.
	return append(p, 53, 1, 1, 255)
}

func apyDHCPFrame(srcMAC net.HardwareAddr) []byte {
	return apyIPv4UDP(apyBcastMAC, srcMAC, apyIP4(0, 0, 0, 0), apyIP4(255, 255, 255, 255),
		68, 67, apyDHCPDiscover(srcMAC))
}

// apyGenericFrame is an ordinary UDP frame to .4.1:80 — not DHCP, not a
// UDP-forward alloc port, so it falls through every hook to VN+broadcast
// (the frame shape whose VN feed draws gVisor RSTs in AP rooms).
func apyGenericFrame() []byte {
	return apyIPv4UDP(tGwMAC, apyStationMAC, apyIP4(192, 168, 4, 50), apyIP4(192, 168, 4, 1),
		12345, 80, []byte("guest-http-ish"))
}

// --- harness ---

type apyMsg struct {
	mt  int
	msg []byte
}

// apyHarness is one Room + WS server running the real handleClient,
// plus the drained VN-pipe frames and per-client message readers.
type apyHarness struct {
	room *Room
	url  string
	srv  *httptest.Server
	vn   chan []byte
}

func newAPYHarness(t *testing.T, name string) *apyHarness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	pipe1, pipe2, err := connLoopback()
	if err != nil {
		t.Fatalf("connLoopback: %v", err)
	}
	room := &Room{
		SessionId: name,
		Clients:   make(map[*Client]bool),
		PipeToVN:  pipe2,
		Ctx:       ctx,
		Cancel:    cancel,
		NextIP:    2,
		MacToIP:   make(map[string]net.IP),
	}
	h := &apyHarness{room: room, vn: make(chan []byte, 64)}
	// Drain the VN pipe exactly like gvisorToClientsLoop's reader would
	// see length-prefixed frames.
	go func() {
		defer pipe1.Close()
		for {
			var ln uint32
			if err := binary.Read(pipe1, binary.BigEndian, &ln); err != nil {
				return
			}
			buf := make([]byte, ln)
			if _, err := io.ReadFull(pipe1, buf); err != nil {
				return
			}
			select {
			case h.vn <- buf:
			default:
			}
		}
	}()
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		cl := &Client{Conn: c}
		room.Lock()
		room.Clients[cl] = true
		room.Unlock()
		handleClient(cl, room)
	}))
	h.url = "ws" + strings.TrimPrefix(h.srv.URL, "http")
	t.Cleanup(func() {
		cancel()
		h.srv.Close()
		pipe1.Close()
		pipe2.Close()
	})
	return h
}

// apyDial connects one client and starts forwarding everything it
// receives (text and binary) onto a channel.
func (h *apyHarness) apyDial(t *testing.T) (*websocket.Conn, chan apyMsg) {
	t.Helper()
	c := wsDial(t, h.url)
	ch := make(chan apyMsg, 64)
	go func() {
		for {
			mt, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			ch <- apyMsg{mt, append([]byte(nil), msg...)}
		}
	}()
	t.Cleanup(func() { c.Close() })
	return c, ch
}

func apyWaitClaim(t *testing.T, room *Room) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if room.APOwnerSet() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("room AP owner was never claimed")
}

// apyNextBinary waits for the next binary message containing want
// (skipping others, bounded by timeout).
func apyNextBinary(t *testing.T, ch chan apyMsg, want string, timeout time.Duration) []byte {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case m := <-ch:
			if m.mt == websocket.BinaryMessage && strings.Contains(string(m.msg), want) {
				return m.msg
			}
			if m.mt == websocket.BinaryMessage && want == "" {
				return m.msg
			}
		case <-time.After(time.Until(deadline)):
			t.Fatalf("timed out waiting for binary containing %q", want)
		}
	}
	t.Fatalf("timed out waiting for binary containing %q", want)
	return nil
}

func apyDrain(ch chan apyMsg) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

func apyAssertSilent(t *testing.T, what string, ch chan apyMsg, d time.Duration) {
	t.Helper()
	select {
	case m := <-ch:
		t.Fatalf("%s: unexpected message (type=%d len=%d %q)", what, m.mt, len(m.msg), m.msg)
	case <-time.After(d):
	}
}

func apyAssertNoVN(t *testing.T, h *apyHarness, d time.Duration) {
	t.Helper()
	select {
	case f := <-h.vn:
		t.Fatalf("frame unexpectedly fed to VN (len=%d)", len(f))
	case <-time.After(d):
	}
}

// --- tests ---

func TestGatePredicates(t *testing.T) {
	room := &Room{Clients: make(map[*Client]bool)}
	owner := &Client{}
	foreign := &Client{}
	gen := apyGenericFrame() // src stationMAC -> gwMAC, .50 -> .1:80

	// Unclaimed: byte-identical old behaviour for every sender.
	if !shouldServeDHCP(room, owner) || !shouldServeDHCP(room, foreign) || !shouldServeDHCP(room, nil) {
		t.Fatal("unclaimed room: want DHCP served for all senders")
	}
	if !shouldFeedVN(room, foreign, false, gen) || !shouldFeedVN(room, owner, false, gen) {
		t.Fatal("unclaimed room: want VN fed for all senders")
	}
	if shouldFeedVN(room, foreign, true, gen) {
		t.Fatal("ESP-NOW frame must never feed VN")
	}

	room.ClaimAPOwner(owner)
	if !room.APOwnerSet() {
		t.Fatal("ClaimAPOwner did not stick")
	}
	// DHCP: only the owner's connection yields; foreign still served.
	if shouldServeDHCP(room, owner) {
		t.Fatal("claimed-AP room: owner DISCOVER must yield to the guest AP")
	}
	if !shouldServeDHCP(room, foreign) || !shouldServeDHCP(room, nil) {
		t.Fatal("claimed-AP room: foreign DHCP must still be served by the gateway")
	}
	// VN: owner-conn frames withheld; foreign frames to the gateway MAC
	// (including gateway services at .1) still fed.
	if shouldFeedVN(room, owner, false, gen) {
		t.Fatal("claimed-AP room: owner-conn frame must not feed VN (RST poison)")
	}
	if !shouldFeedVN(room, foreign, false, gen) {
		t.Fatal("claimed-AP room: foreign frame to gateway MAC must still feed VN")
	}
	// MAC scoping: once the AP MAC is learned from the owner, foreign
	// frames to/from it are AP-owned; non-owner learning is a no-op.
	room.learnAPOwnerMAC(owner, apyAPMAC)
	room.learnAPOwnerMAC(foreign, apyExtraMAC) // must NOT stick
	if room.hasAPOwnerMAC(apyExtraMAC) {
		t.Fatal("learnAPOwnerMAC accepted a MAC from a non-owner")
	}
	toAP := apyIPv4UDP(apyAPMAC, apyStationMAC, apyIP4(192, 168, 4, 50), apyIP4(192, 168, 4, 1), 12345, 41010, []byte("x"))
	fromAP := apyIPv4UDP(apyStationMAC, apyAPMAC, apyIP4(192, 168, 4, 1), apyIP4(192, 168, 4, 50), 41010, 12345, []byte("x"))
	if shouldFeedVN(room, foreign, false, toAP) {
		t.Fatal("claimed-AP room: foreign frame TO the AP MAC must not feed VN")
	}
	if shouldFeedVN(room, foreign, false, fromAP) {
		t.Fatal("claimed-AP room: foreign frame FROM the AP MAC must not feed VN")
	}
	// .1-sourced frames are AP-owned by definition, whatever the MACs.
	srcDot1 := apyIPv4UDP(tGwMAC, apyExtraMAC, apyIP4(192, 168, 4, 1), apyIP4(192, 168, 4, 50), 41010, 12345, []byte("x"))
	if shouldFeedVN(room, foreign, false, srcDot1) {
		t.Fatal("claimed-AP room: frame sourcing .1 must not feed VN")
	}
	// Moving the claim resets the learned MACs.
	room.ClaimAPOwner(&Client{})
	if !shouldFeedVN(room, foreign, false, toAP) {
		t.Fatal("claim change must clear learned owner MACs (frame to old AP MAC feeds VN)")
	}
}

// claimedAPRoom sets up room+server and claims the AP via claimFn(A),
// returning both clients with drained channels.
func claimedAPRoom(t *testing.T, name string, claim func(t *testing.T, a *websocket.Conn)) (*apyHarness, *websocket.Conn, chan apyMsg, *websocket.Conn, chan apyMsg) {
	t.Helper()
	h := newAPYHarness(t, name)
	a, aCh := h.apyDial(t)
	b, bCh := h.apyDial(t)
	claim(t, a)
	apyWaitClaim(t, h.room)
	apyDrain(aCh)
	apyDrain(bCh)
	apyAssertNoVN(t, h, 100*time.Millisecond)
	return h, a, aCh, b, bCh
}

func TestClaimedAPViaARP_OwnerScopedYield(t *testing.T) {
	claim := func(t *testing.T, a *websocket.Conn) {
		if err := a.WriteMessage(websocket.BinaryMessage, apyARPClaim()); err != nil {
			t.Fatal(err)
		}
	}
	h, a, aCh, b, bCh := claimedAPRoom(t, "apy-arp", claim)

	// (a) Owner-conn DISCOVER (relayed station riding the AP owner's
	// socket, ESP32 wifiSta topology): broadcast to the peer, NO
	// gateway OFFER to the owner, NO VN feed — the guest AP leases it.
	discover := apyDHCPFrame(apyStationMAC)
	if err := a.WriteMessage(websocket.BinaryMessage, discover); err != nil {
		t.Fatal(err)
	}
	got := apyNextBinary(t, bCh, "", 2*time.Second)
	if len(got) != len(discover) {
		t.Fatalf("peer got %d bytes, want the %d-byte DISCOVER broadcast", len(got), len(discover))
	}
	apyAssertSilent(t, "owner must get no gateway OFFER (ARP claim)", aCh, 300*time.Millisecond)
	apyAssertNoVN(t, h, 200*time.Millisecond)

	// (b) Foreign DISCOVER on B: gateway OFFER to B, and NOT broadcast
	// to the AP (silence on A proves no duplicate-offer exposure).
	if err := b.WriteMessage(websocket.BinaryMessage, apyDHCPFrame(apyExtraMAC)); err != nil {
		t.Fatal(err)
	}
	if apyDHCPOffer(t, bCh, 3*time.Second) == nil {
		t.Fatal("foreign DISCOVER got no gateway OFFER in claimed room")
	}
	apyAssertSilent(t, "foreign DISCOVER must not be broadcast to the AP", aCh, 300*time.Millisecond)
	apyAssertNoVN(t, h, 200*time.Millisecond) // DHCP never feeds VN, either way

	// (c) Owner-conn ordinary frame: broadcast only, no VN.
	gen := apyGenericFrame()
	if err := a.WriteMessage(websocket.BinaryMessage, gen); err != nil {
		t.Fatal(err)
	}
	apyNextBinary(t, bCh, "", 2*time.Second)
	apyAssertNoVN(t, h, 300*time.Millisecond)

	// (d) Foreign ordinary frame to the gateway MAC: VN fed verbatim
	// AND broadcast to the AP peer (foreign board keeps host networking).
	// Distinct foreign MAC/IP: the station MAC above was legitimately
	// learned as AP-side when it rode the owner's connection in (a).
	gen = apyIPv4UDP(tGwMAC, apyForeignMAC, apyIP4(192, 168, 4, 99), apyIP4(192, 168, 4, 1), 12345, 80, []byte("guest-http-ish"))
	if err := b.WriteMessage(websocket.BinaryMessage, gen); err != nil {
		t.Fatal(err)
	}
	select {
	case f := <-h.vn:
		if string(f) != string(gen) {
			t.Fatalf("VN got %d bytes, want the foreign generic frame verbatim", len(f))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("foreign frame was not fed to VN in claimed room")
	}
	apyNextBinary(t, aCh, "", 2*time.Second)

	// (e) Foreign frame TO the AP MAC (station board on its own socket,
	// Pico topology): broadcast to the AP, but NOT fed to VN — the AP
	// MAC was learned from the ARP claim frame. Draining the VN channel
	// first so only this frame's (non-)feed is observed.
	toAP := apyIPv4UDP(apyAPMAC, apyStationMAC, apyIP4(192, 168, 4, 50), apyIP4(192, 168, 4, 1), 12345, 41010, []byte("hello-ap"))
	if err := b.WriteMessage(websocket.BinaryMessage, toAP); err != nil {
		t.Fatal(err)
	}
	apyNextBinary(t, aCh, "", 2*time.Second)
	apyAssertNoVN(t, h, 300*time.Millisecond)

	// (f) Foreign frame SOURCING .1: AP-owned by definition, no VN.
	srcDot1 := apyIPv4UDP(tGwMAC, apyExtraMAC, apyIP4(192, 168, 4, 1), apyIP4(192, 168, 4, 50), 41010, 12345, []byte("spoof"))
	if err := b.WriteMessage(websocket.BinaryMessage, srcDot1); err != nil {
		t.Fatal(err)
	}
	apyNextBinary(t, aCh, "", 2*time.Second)
	apyAssertNoVN(t, h, 300*time.Millisecond)
}

func TestClaimedAPViaTextToken_OwnerScopedYield(t *testing.T) {
	claim := func(t *testing.T, a *websocket.Conn) {
		if err := a.WriteMessage(websocket.TextMessage, []byte("AP_OWNER")); err != nil {
			t.Fatal(err)
		}
	}
	h, a, aCh, b, bCh := claimedAPRoom(t, "apy-token", claim)

	// (a) Owner-conn DISCOVER before any MAC is learned (token claim):
	// sender-scoped yield alone must broadcast it, never serve it.
	discover := apyDHCPFrame(apyStationMAC)
	if err := a.WriteMessage(websocket.BinaryMessage, discover); err != nil {
		t.Fatal(err)
	}
	apyNextBinary(t, bCh, "", 2*time.Second)
	apyAssertSilent(t, "owner must get no gateway OFFER (token claim)", aCh, 300*time.Millisecond)

	// (b) Foreign DISCOVER on B: gateway OFFER, nothing to the AP.
	if err := b.WriteMessage(websocket.BinaryMessage, apyDHCPFrame(apyExtraMAC)); err != nil {
		t.Fatal(err)
	}
	if apyDHCPOffer(t, bCh, 3*time.Second) == nil {
		t.Fatal("foreign DISCOVER got no gateway OFFER (token claim)")
	}
	apyAssertSilent(t, "foreign DISCOVER must not reach the AP (token claim)", aCh, 300*time.Millisecond)

	// (c) Owner-conn frame from the AP MAC: broadcast, no VN — and it
	// teaches the gateway the AP MAC for cross-socket scoping.
	apFrame := apyIPv4UDP(tGwMAC, apyAPMAC, apyIP4(192, 168, 4, 1), apyIP4(192, 168, 4, 50), 41010, 12345, []byte("ap-orig"))
	if err := a.WriteMessage(websocket.BinaryMessage, apFrame); err != nil {
		t.Fatal(err)
	}
	apyNextBinary(t, bCh, "", 2*time.Second)
	apyAssertNoVN(t, h, 300*time.Millisecond)

	// (d) Foreign frame TO the now-learned AP MAC: broadcast, no VN.
	toAP := apyIPv4UDP(apyAPMAC, apyStationMAC, apyIP4(192, 168, 4, 50), apyIP4(192, 168, 4, 1), 12345, 41010, []byte("hello-ap"))
	if err := b.WriteMessage(websocket.BinaryMessage, toAP); err != nil {
		t.Fatal(err)
	}
	apyNextBinary(t, aCh, "", 2*time.Second)
	apyAssertNoVN(t, h, 300*time.Millisecond)

	// (e) Foreign frame to the gateway MAC still feeds VN. Distinct
	// foreign MAC/IP (the station MAC was learned AP-side via the
	// owner's connection in (a)/(c) neighbourhood).
	gen := apyIPv4UDP(tGwMAC, apyForeignMAC, apyIP4(192, 168, 4, 99), apyIP4(192, 168, 4, 1), 12345, 80, []byte("guest-http-ish"))
	if err := b.WriteMessage(websocket.BinaryMessage, gen); err != nil {
		t.Fatal(err)
	}
	select {
	case f := <-h.vn:
		if string(f) != string(gen) {
			t.Fatalf("VN got %d bytes, want the foreign generic frame verbatim", len(f))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("foreign frame was not fed to VN (token claim)")
	}
	apyNextBinary(t, aCh, "", 2*time.Second)
}

func TestClaimDisconnectClearsScope(t *testing.T) {
	claim := func(t *testing.T, a *websocket.Conn) {
		if err := a.WriteMessage(websocket.TextMessage, []byte("AP_OWNER")); err != nil {
			t.Fatal(err)
		}
	}
	h, a, aCh, b, bCh := claimedAPRoom(t, "apy-disc", claim)

	// Teach the AP MAC via the owner conn, then prove scoping is live:
	// a foreign frame to the AP MAC is broadcast but not VN-fed.
	apFrame := apyIPv4UDP(tGwMAC, apyAPMAC, apyIP4(192, 168, 4, 1), apyIP4(192, 168, 4, 50), 41010, 12345, []byte("ap-orig"))
	if err := a.WriteMessage(websocket.BinaryMessage, apFrame); err != nil {
		t.Fatal(err)
	}
	apyNextBinary(t, bCh, "", 2*time.Second)
	apyAssertNoVN(t, h, 200*time.Millisecond)
	toAP := apyIPv4UDP(apyAPMAC, apyStationMAC, apyIP4(192, 168, 4, 50), apyIP4(192, 168, 4, 1), 12345, 41010, []byte("hello-ap"))
	if err := b.WriteMessage(websocket.BinaryMessage, toAP); err != nil {
		t.Fatal(err)
	}
	apyNextBinary(t, aCh, "", 2*time.Second)
	apyAssertNoVN(t, h, 300*time.Millisecond)

	// Owner disconnects: claim + learned MACs clear (removeClient).
	a.Close()
	deadline := time.Now().Add(3 * time.Second)
	for h.room.APOwnerSet() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if h.room.APOwnerSet() {
		t.Fatal("AP claim did not clear on owner disconnect")
	}
	if h.room.hasAPOwnerMAC(apyAPMAC) {
		t.Fatal("learned owner MACs did not clear on owner disconnect")
	}

	// The same foreign frame to the old AP MAC now feeds VN again
	// (unclaimed room), and foreign DHCP is served as before.
	if err := b.WriteMessage(websocket.BinaryMessage, toAP); err != nil {
		t.Fatal(err)
	}
	select {
	case f := <-h.vn:
		if string(f) != string(toAP) {
			t.Fatalf("VN got %d bytes, want the toAP frame verbatim after disconnect", len(f))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("frame to old AP MAC was not VN-fed after owner disconnect cleared the scope")
	}
}

func TestUnclaimedRoom_UnchangedDHCPAndVN(t *testing.T) {
	h := newAPYHarness(t, "apy-plain")
	_, peerCh := h.apyDial(t) // a peer: DHCP must NOT be broadcast to it
	c, cCh := h.apyDial(t)

	// (a) Gateway DHCP still serves: sender gets a binary OFFER
	// (UDP 67->68). handleDHCP may prepend BOARD_IP text first.
	if err := c.WriteMessage(websocket.BinaryMessage, apyDHCPFrame(apyExtraMAC)); err != nil {
		t.Fatal(err)
	}
	offer := apyDHCPOffer(t, cCh, 3*time.Second)
	if offer == nil {
		t.Fatal("no gateway DHCP OFFER in unclaimed room")
	}
	apyAssertSilent(t, "DHCP frame must not be broadcast in unclaimed room", peerCh, 200*time.Millisecond)
	apyAssertNoVN(t, h, 200*time.Millisecond) // DHCP never feeds VN, either way

	// (b) Ordinary frame still feeds VN and broadcasts to the peer.
	gen := apyGenericFrame()
	if err := c.WriteMessage(websocket.BinaryMessage, gen); err != nil {
		t.Fatal(err)
	}
	select {
	case f := <-h.vn:
		if string(f) != string(gen) {
			t.Fatalf("VN got %d bytes, want the generic frame verbatim", len(f))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("generic frame was not fed to VN in unclaimed room")
	}
	apyNextBinary(t, peerCh, "", 2*time.Second) // broadcast still happens
}

// apyDHCPOffer scans messages for a DHCP OFFER (UDP src port 67) and
// returns its frame, or nil on timeout.
func apyDHCPOffer(t *testing.T, ch chan apyMsg, timeout time.Duration) []byte {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case m := <-ch:
			if m.mt != websocket.BinaryMessage || len(m.msg) < 14+20+8 {
				continue
			}
			udp := m.msg[14+20:]
			if binary.BigEndian.Uint16(udp[0:]) == 67 {
				return m.msg
			}
		case <-time.After(time.Until(deadline)):
			return nil
		}
	}
	return nil
}
