package main

// Per-session IPv6 for isolated sbc- rooms: prefix allocation, RA with
// the room prefix + RDNSS at the room ULA, NS/echo for the room ULA, and
// DNS64 synthesis addressed to (and answered from) the room ULA. The
// ESP32/Pico realms keep their existing behaviour (icmpv6_test.go,
// nat64_test.go).

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/miekg/dns"
)

func sbcTestRoom(seq int) *Room {
	room := &Room{
		SessionId: "sbc-9999-test",
		Isolated:  true,
		Clients:   make(map[*Client]bool),
		MacToIP:   make(map[string]net.IP),
	}
	room.V6Prefix = sbcV6Prefix(seq)
	ula := make([]byte, 16)
	copy(ula, room.V6Prefix)
	ula[15] = 1
	room.V6GwULA = net.IP(ula)
	return room
}

func TestSbcV6PrefixAllocation(t *testing.T) {
	if got := sbcV6Prefix(0).String(); got != "fd00:10::" {
		t.Fatalf("seq0 prefix = %s, want fd00:10::", got)
	}
	if got := sbcV6Prefix(1).String(); got != "fd00:11::" {
		t.Fatalf("seq1 prefix = %s, want fd00:11::", got)
	}
	// Distinct from the ESP32 (fd00::/64) and Pico (fd00:4::/64) realms.
	for seq := 0; seq < 240; seq++ {
		p := sbcV6Prefix(seq)
		if p.Equal(net.ParseIP("fd00::")) || p.Equal(net.ParseIP("fd00:4::")) {
			t.Fatalf("seq %d collides with a board realm: %s", seq, p)
		}
	}
	// Room ULA helpers: sbc room uses its own, others fall back to Pico.
	r := sbcTestRoom(0)
	if !roomV6ULA(r).Equal(net.ParseIP("fd00:10::1")) {
		t.Fatalf("room ULA = %s", roomV6ULA(r))
	}
	if !roomV6ULA(nil).Equal(gwULA) || !roomV6ULA(&Room{}).Equal(gwULA) {
		t.Fatalf("non-sbc rooms must keep the fd00:4::1 default")
	}
	if !isSbcIsolatedRoom(r) || isSbcIsolatedRoom(&Room{SessionId: "sbc-x"}) {
		t.Fatalf("isSbcIsolatedRoom misclassifies rooms")
	}
	// RA for the sbc room carries its prefix and RDNSS=room ULA.
	ra := buildRAFor(ip6All, mcAll, roomV6Prefix8(r), roomV6ULA(r))
	if !bytes.Contains(ra, r.V6Prefix[:8]) {
		t.Fatalf("RA lacks the sbc prefix")
	}
	if !bytes.Contains(ra, r.V6GwULA) {
		t.Fatalf("RA lacks the RDNSS room ULA")
	}
}

func withSbcV6Server(t *testing.T, room *Room) (string, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	room.Ctx = ctx
	room.Cancel = cancel
	room.NAT64 = newNat64Engine(ctx.Done())
	go room.NAT64.sweepLoop()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		cl := &Client{Conn: c}
		room.Lock()
		room.Clients[cl] = true
		room.Unlock()
		defer func() {
			room.Lock()
			delete(room.Clients, cl)
			room.Unlock()
		}()
		for {
			mt, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			if mt == websocket.BinaryMessage {
				if handleICMPv6Room(msg, cl, room) {
					continue
				}
				handleNAT64(msg, cl, room)
			}
		}
	}))
	return "ws" + strings.TrimPrefix(srv.URL, "http"), func() { cancel(); srv.Close() }
}

func TestSbcRoomRSNAEcho(t *testing.T) {
	room := sbcTestRoom(0)
	url, done := withSbcV6Server(t, room)
	defer done()
	c := wsDial(t, url)
	defer c.Close()

	// RS (src link-local, dst all-routers) -> RA with sbc prefix/RDNSS.
	rs := make([]byte, 8)
	rs[0] = 133
	if err := c.WriteMessage(websocket.BinaryMessage, mkFrame(t, mcAll, tMyIP, ip6All, rs)); err != nil {
		t.Fatal(err)
	}
	ra := wsRead(t, c, 5*time.Second)
	if ra == nil || len(ra) < 54 || ra[54] != 134 {
		t.Fatalf("no RA reply (frame=%v)", ra)
	}
	if !net.IP(ra[22:38]).Equal(gwLL) {
		t.Fatalf("RA src = %s, want %s", net.IP(ra[22:38]), gwLL)
	}
	if !bytes.Contains(ra, room.V6Prefix[:8]) || !bytes.Contains(ra, room.V6GwULA) {
		t.Fatalf("RA lacks sbc prefix/RDNSS")
	}

	// NS for the room ULA -> NA from the room ULA. 32 B as on the wire
	// (24 B header/target + source link-layer option), like Linux sends.
	ns := make([]byte, 32)
	ns[0] = 135
	copy(ns[8:24], room.V6GwULA)
	ns[24] = 1
	ns[25] = 1
	copy(ns[26:32], tMyMAC)
	if err := c.WriteMessage(websocket.BinaryMessage, mkFrame(t, tGwMAC, tMyIP, room.V6GwULA, ns)); err != nil {
		t.Fatal(err)
	}
	na := wsRead(t, c, 5*time.Second)
	if na == nil || len(na) < 54 || na[54] != 136 || !net.IP(na[22:38]).Equal(room.V6GwULA) {
		t.Fatalf("bad NA for room ULA: %v", na)
	}

	// Echo to the room ULA -> reply from the room ULA.
	ec := []byte{128, 0, 0, 0, 0x12, 0x34, 0, 1, 'x'}
	if err := c.WriteMessage(websocket.BinaryMessage, mkFrame(t, tGwMAC, tMyIP, room.V6GwULA, ec)); err != nil {
		t.Fatal(err)
	}
	rep := wsRead(t, c, 5*time.Second)
	if rep == nil || len(rep) < 54 || rep[54] != 129 || !net.IP(rep[22:38]).Equal(room.V6GwULA) {
		t.Fatalf("bad echo reply for room ULA: %v", rep)
	}

	// Echo to the Pico ULA is NOT answered in an sbc room (isolation).
	if err := c.WriteMessage(websocket.BinaryMessage, mkFrame(t, tGwMAC, tMyIP, gwULA, ec)); err != nil {
		t.Fatal(err)
	}
	if got := wsRead(t, c, 600*time.Millisecond); got != nil {
		t.Fatalf("sbc room answered a Pico-realm echo")
	}
}

func TestDNSServerAddrNormalization(t *testing.T) {
	// /etc/resolv.conf lists bare IPs; Exchange needs host:port. This
	// was the live DNS64 failure against a stub resolver (127.0.0.53).
	cases := map[string]string{
		"127.0.0.53":       "127.0.0.53:53",
		"8.8.8.8":          "8.8.8.8:53",
		"1.1.1.1:5353":     "1.1.1.1:5353",
		"127.0.0.1:53":     "127.0.0.1:53",
		"2001:4860:4860::": "[2001:4860:4860::]:53",
	}
	for in, want := range cases {
		if got := dnsServerAddr(in); got != want {
			t.Fatalf("dnsServerAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

// readSbcDNSReply reads one UDP/DNS reply frame addressed from the
// room ULA to guest6 on sport, returning the parsed DNS message.
func readSbcDNSReply(t *testing.T, c *websocket.Conn, room *Room, guest6 net.IP, sport uint16) *dns.Msg {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		f := wsRead(t, c, time.Until(deadline))
		if f == nil || len(f) < 62 || f[12] != 0x86 || f[13] != 0xDD {
			continue
		}
		ip := f[14:]
		if ip[0]>>4 != 6 || ip[6] != 17 {
			continue
		}
		if !net.IP(ip[8:24]).Equal(room.V6GwULA) || !net.IP(ip[24:40]).Equal(guest6) {
			continue
		}
		ln := int(binary.BigEndian.Uint16(ip[4:6]))
		uh := ip[40 : 40+ln]
		if binary.BigEndian.Uint16(uh[2:4]) != sport {
			continue
		}
		resp := new(dns.Msg)
		if err := resp.Unpack(uh[8:]); err != nil {
			t.Fatal(err)
		}
		return resp
	}
	t.Fatal("no DNS reply frame")
	return nil
}

func TestSbcRoomDNS64PassthroughTXID(t *testing.T) {
	room := sbcTestRoom(0)
	url, done := withSbcV6Server(t, room)
	defer done()
	addr, stopDNS := startFakeDNS(t)
	defer stopDNS()
	testDNSServer = addr
	defer func() { testDNSServer = "" }()

	guest6 := append(net.IP{}, room.V6Prefix...)
	guest6[15] = 2
	c := wsDial(t, url)
	defer c.Close()
	// both.test has real A and AAAA records: both take passthrough paths
	// (upstream resp), which must carry the GUEST's TXID back, not the
	// randomized upstream one (dnsExchange assigns its own ID).
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		sport := uint16(53100 + qt)
		m := new(dns.Msg)
		m.SetQuestion("both.test.", qt)
		guestID := m.Id
		q, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		frame := mkUDPseg(t, guest6, room.V6GwULA, sport, 53, q)
		if err := c.WriteMessage(websocket.BinaryMessage, frame); err != nil {
			t.Fatal(err)
		}
		resp := readSbcDNSReply(t, c, room, guest6, sport)
		if resp.Id != guestID {
			t.Fatalf("qtype %d: reply TXID %#x, want guest TXID %#x", qt, resp.Id, guestID)
		}
		if len(resp.Answer) != 1 {
			t.Fatalf("qtype %d: want 1 passthrough answer, got %d", qt, len(resp.Answer))
		}
	}
}

func TestOversizeGuestFrameClosesClient(t *testing.T) {
	h := newAPYHarness(t, "oversize-test")
	c := wsDial(t, h.url)
	defer c.Close()
	big := make([]byte, 40000)
	copy(big[12:], []byte{0x08, 0x00})
	if err := c.WriteMessage(websocket.BinaryMessage, big); err != nil {
		t.Logf("client write of oversize frame failed (acceptable): %v", err)
	}
	// The hub's read limit must error the server read loop, which
	// removes the client and closes the socket: our next read fails
	// instead of the frame being silently buffered/dropped.
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _, err := c.ReadMessage()
	if err == nil {
		t.Fatalf("oversize frame did not close the client connection")
	}
}

func TestDHCPRateLimitPerClient(t *testing.T) {
	h := newAPYHarness(t, "dhcp-rate-test")
	c := wsDial(t, h.url)
	defer c.Close()
	const total = 30
	for i := 0; i < total; i++ {
		mac := net.HardwareAddr{0x02, 0xee, byte(i >> 8), byte(i), 0xaa, 0x55}
		if err := c.WriteMessage(websocket.BinaryMessage, apyDHCPFrame(mac)); err != nil {
			t.Fatalf("send discover %d: %v", i, err)
		}
	}
	offers := 0
	// One overall deadline for the whole collection: gorilla conns must
	// not be re-read after a read-deadline error (it panics), so set the
	// deadline once and read until it expires.
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		_, msg, err := c.ReadMessage()
		if err != nil {
			break
		}
		if len(msg) >= 14 && binary.BigEndian.Uint16(msg[12:14]) == 0x0800 {
			offers++
		}
	}
	if offers == 0 {
		t.Fatalf("no DHCP offers received at all (rate limiter too strict?)")
	}
	if offers > dhcpRateMax {
		t.Fatalf("got %d offers for %d discovers, rate limit %d not enforced", offers, total, dhcpRateMax)
	}
}

func TestSbcRoomDNS64SynthesizesToRoomULA(t *testing.T) {
	room := sbcTestRoom(0)
	url, done := withSbcV6Server(t, room)
	defer done()
	addr, stopDNS := startFakeDNS(t)
	defer stopDNS()
	testDNSServer = addr
	defer func() { testDNSServer = "" }()

	guest6 := append(net.IP{}, room.V6Prefix...)
	guest6[15] = 2
	c := wsDial(t, url)
	defer c.Close()
	m := new(dns.Msg)
	m.SetQuestion("a-only.test.", dns.TypeAAAA)
	q, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	frame := mkUDPseg(t, guest6, room.V6GwULA, 53001, 53, q)
	if err := c.WriteMessage(websocket.BinaryMessage, frame); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		f := wsRead(t, c, time.Until(deadline))
		if f == nil || len(f) < 62 || f[12] != 0x86 || f[13] != 0xDD {
			continue
		}
		ip := f[14:]
		if ip[0]>>4 != 6 || ip[6] != 17 {
			continue
		}
		if !net.IP(ip[8:24]).Equal(room.V6GwULA) || !net.IP(ip[24:40]).Equal(guest6) {
			continue
		}
		ln := int(binary.BigEndian.Uint16(ip[4:6]))
		uh := ip[40 : 40+ln]
		if ip6UpperSum(ip[8:24], ip[24:40], 17, uh) != 0 {
			t.Fatal("bad DNS64 UDP checksum")
		}
		if binary.BigEndian.Uint16(uh[0:2]) != 53 || binary.BigEndian.Uint16(uh[2:4]) != 53001 {
			continue
		}
		resp := new(dns.Msg)
		if err := resp.Unpack(uh[8:]); err != nil {
			t.Fatal(err)
		}
		if len(resp.Answer) != 1 {
			t.Fatalf("want 1 synthesized AAAA, got %d (%v)", len(resp.Answer), resp.Answer)
		}
		a, ok := resp.Answer[0].(*dns.AAAA)
		if !ok {
			t.Fatalf("not AAAA: %v", resp.Answer[0])
		}
		want := append(append([]byte{}, nat64Prefix[:12]...), 192, 0, 2, 1)
		if !a.AAAA.Equal(net.IP(want)) {
			t.Fatalf("bad synthesized addr %v, want %v", a.AAAA, net.IP(want))
		}
		return
	}
	t.Fatal("no DNS64 reply to room ULA")
}
