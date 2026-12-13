package main

import (
	"bytes"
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
	"github.com/miekg/dns"
)

var (
	n6MAC  = net.HardwareAddr{0x02, 0x12, 0x34, 0x56, 0x78, 0x02}
	n6ULA  = net.ParseIP("fd00:4::dcad:beff:feef:cafe").To16()
	n6WKP  = net.ParseIP("64:ff9b::7f00:1").To16()
	n6GUA6 = net.ParseIP("fd00:4::9").To16()
)

func mkIP6(t *testing.T, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, nxt byte, payload []byte) []byte {
	t.Helper()
	f := make([]byte, 14+40+len(payload))
	copy(f[0:], dstMAC)
	copy(f[6:], n6MAC)
	f[12], f[13] = 0x86, 0xDD
	f[14] = 0x60
	binary.BigEndian.PutUint16(f[18:], uint16(len(payload)))
	f[20], f[21] = nxt, 64
	copy(f[22:], srcIP.To16())
	copy(f[38:], dstIP.To16())
	copy(f[54:], payload)
	return f
}

func mkTCPseg(t *testing.T, srcIP, dstIP net.IP, sport, dport uint16, seq, ack uint32, flags byte, payload []byte) []byte {
	t.Helper()
	th := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(th[0:2], sport)
	binary.BigEndian.PutUint16(th[2:4], dport)
	binary.BigEndian.PutUint32(th[4:8], seq)
	binary.BigEndian.PutUint32(th[8:12], ack)
	th[12], th[13] = 0x50, flags
	binary.BigEndian.PutUint16(th[14:16], 8192)
	copy(th[20:], payload)
	cs := ip6UpperSum(srcIP, dstIP, 6, th)
	if cs == 0 {
		cs = 0xFFFF
	}
	binary.BigEndian.PutUint16(th[16:18], cs)
	return mkIP6(t, gwMAC6, srcIP, dstIP, 6, th)
}

func mkUDPseg(t *testing.T, srcIP, dstIP net.IP, sport, dport uint16, payload []byte) []byte {
	t.Helper()
	uh := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(uh[0:2], sport)
	binary.BigEndian.PutUint16(uh[2:4], dport)
	binary.BigEndian.PutUint16(uh[4:6], uint16(8+len(payload)))
	copy(uh[8:], payload)
	cs := ip6UpperSum(srcIP, dstIP, 17, uh)
	if cs == 0 {
		cs = 0xFFFF
	}
	binary.BigEndian.PutUint16(uh[6:8], cs)
	return mkIP6(t, gwMAC6, srcIP, dstIP, 17, uh)
}

type tcpSeg struct {
	flags   byte
	seq     uint32
	ack     uint32
	payload []byte
	src     net.IP
	dst     net.IP
	// frameLen is the full Ethernet frame length the guest NIC sees
	// (14-byte header + IP packet); ipLen is the IP total length.
	frameLen int
	ipLen    int
	mss      uint16
	hasMSS   bool
}

// testMSSOption parses the TCP MSS option from a segment's header
// independently of the gateway code (wire-format check).
func testMSSOption(th []byte) (uint16, bool) {
	if len(th) < 20 {
		return 0, false
	}
	doff := int(th[12]>>4) * 4
	if doff < 20 || doff > len(th) {
		return 0, false
	}
	opts := th[20:doff]
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == 0 {
			break
		}
		if kind == 1 {
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		l := int(opts[i+1])
		if l < 2 || i+l > len(opts) {
			break
		}
		if kind == 2 && l >= 4 {
			return binary.BigEndian.Uint16(opts[i+2 : i+4]), true
		}
		i += l
	}
	return 0, false
}

func readSeg(t *testing.T, c *websocket.Conn, timeout time.Duration) *tcpSeg {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		f := wsRead(t, c, time.Until(deadline))
		if f == nil {
			t.Fatal("no frame")
		}
		if len(f) < 14+40+20 || f[12] != 0x86 || f[13] != 0xDD {
			continue
		}
		ip := f[14:]
		if ip[0]>>4 != 6 || ip[6] != 6 {
			continue
		}
		ln := int(binary.BigEndian.Uint16(ip[4:6]))
		th := ip[40 : 40+ln]
		if ip6UpperSum(ip[8:24], ip[24:40], 6, th) != 0 {
			t.Fatal("bad TCP checksum")
		}
		doff := int(th[12]>>4) * 4
		mssVal, hasMSS := testMSSOption(th)
		return &tcpSeg{flags: th[13], seq: binary.BigEndian.Uint32(th[4:8]),
			ack: binary.BigEndian.Uint32(th[8:12]), payload: append([]byte{}, th[doff:]...),
			src: net.IP(append([]byte{}, ip[8:24]...)), dst: net.IP(append([]byte{}, ip[24:40]...)),
			frameLen: len(f), ipLen: 40 + ln, mss: mssVal, hasMSS: hasMSS}
	}
	t.Fatal("timeout")
	return nil
}

// readData skips pure ACKs and returns the next payload bytes.
func readData(t *testing.T, c *websocket.Conn, timeout time.Duration) []byte {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var out []byte
	for time.Now().Before(deadline) {
		s := readSeg(t, c, time.Until(deadline))
		if len(s.payload) > 0 {
			out = append(out, s.payload...)
			return out
		}
	}
	t.Fatal("no data")
	return nil
}

func withNAT64Server(t *testing.T) (string, *Room, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	room := &Room{Clients: make(map[*Client]bool), Ctx: ctx, Cancel: cancel, MacToIP: make(map[string]net.IP)}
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
				handleNAT64(msg, cl, room)
			}
		}
	}))
	return "ws" + strings.TrimPrefix(srv.URL, "http"), room, func() { cancel(); srv.Close() }
}

// --- echo servers ---

func startTCPEcho(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 2048)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					if _, err := c.Write(buf[:n]); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

func startUDPEcho(t *testing.T) (*net.UDPAddr, func()) {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pc.WriteToUDP(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr), func() { pc.Close() }
}

func TestNAT64TCP(t *testing.T) {
	url, _, cleanup := withNAT64Server(t)
	defer cleanup()
	echoAddr, stopEcho := startTCPEcho(t)
	defer stopEcho()
	ta, err := net.ResolveTCPAddr("tcp4", echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	dport := uint16(ta.Port)
	c := wsDial(t, url)
	defer c.Close()

	const isn = 0x11223344
	syn := mkTCPseg(t, n6ULA, n6WKP, 40001, dport, isn, 0, 0x02, nil)
	if err := c.WriteMessage(websocket.BinaryMessage, syn); err != nil {
		t.Fatal(err)
	}
	// Expect SYN-ACK (skip nothing: engine sends no pure noise here).
	var sa *tcpSeg
	deadline := time.Now().Add(10 * time.Second)
	for {
		sa = readSeg(t, c, time.Until(deadline))
		if sa.flags&0x12 == 0x12 {
			break
		}
	}
	if sa.ack != isn+1 {
		t.Fatalf("bad SYN-ACK ack=%x want %x", sa.ack, isn+1)
	}
	if !sa.src.Equal(n6WKP) || !sa.dst.Equal(n6ULA) {
		t.Fatalf("bad SYN-ACK addrs %v -> %v", sa.src, sa.dst)
	}
	// Complete handshake + send data.
	ack := mkTCPseg(t, n6ULA, n6WKP, 40001, dport, isn+1, sa.seq+1, 0x10, nil)
	if err := c.WriteMessage(websocket.BinaryMessage, ack); err != nil {
		t.Fatal(err)
	}
	data := mkTCPseg(t, n6ULA, n6WKP, 40001, dport, isn+1, sa.seq+1, 0x18, []byte("hello-nat64"))
	if err := c.WriteMessage(websocket.BinaryMessage, data); err != nil {
		t.Fatal(err)
	}
	got := readData(t, c, 10*time.Second)
	if string(got) != "hello-nat64" {
		t.Fatalf("bad echo %q", got)
	}
	// Clean close: FIN -> expect FIN back.
	fin := mkTCPseg(t, n6ULA, n6WKP, 40001, dport, isn+1+uint32(len("hello-nat64")), sa.seq+1+uint32(len(got)), 0x11, nil)
	if err := c.WriteMessage(websocket.BinaryMessage, fin); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(10 * time.Second)
	for {
		s := readSeg(t, c, time.Until(deadline))
		if s.flags&0x01 != 0 {
			return // FIN seen: close dance complete
		}
	}
}

func TestNAT64TCPRefused(t *testing.T) {
	url, _, cleanup := withNAT64Server(t)
	defer cleanup()
	c := wsDial(t, url)
	defer c.Close()
	// Nothing listens on TEST-NET-1 discard-ish high port via loopback-mapped closed port.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	ln.Close()

	const isn = 0xAABBCCDD
	syn := mkTCPseg(t, n6ULA, n6WKP, 40002, closedPort, isn, 0, 0x02, nil)
	if err := c.WriteMessage(websocket.BinaryMessage, syn); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		s := readSeg(t, c, time.Until(deadline))
		if s.flags&0x04 != 0 {
			if s.ack != isn+1 {
				t.Fatalf("bad RST ack=%x", s.ack)
			}
			return
		}
	}
}

func TestNAT64UDP(t *testing.T) {
	url, _, cleanup := withNAT64Server(t)
	defer cleanup()
	uaddr, stopEcho := startUDPEcho(t)
	defer stopEcho()

	c := wsDial(t, url)
	defer c.Close()

	dgram := mkUDPseg(t, n6ULA, n6WKP, 50001, uint16(uaddr.Port), []byte("ping-nat64"))
	if err := c.WriteMessage(websocket.BinaryMessage, dgram); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if time.Now().After(deadline) {
			t.Fatal("no UDP reply")
		}
		c.SetReadDeadline(time.Now().Add(time.Until(deadline)))
		mt, f, err := c.ReadMessage()
		if err != nil || mt != websocket.BinaryMessage {
			t.Fatal("no UDP reply")
		}
		if len(f) < 14+40+8 || f[12] != 0x86 || f[13] != 0xDD {
			continue
		}
		ip := f[14:]
		if ip[0]>>4 != 6 || ip[6] != 17 {
			continue
		}
		ln := int(binary.BigEndian.Uint16(ip[4:6]))
		uh := ip[40 : 40+ln]
		if ip6UpperSum(ip[8:24], ip[24:40], 17, uh) != 0 {
			t.Fatal("bad UDP checksum")
		}
		if binary.BigEndian.Uint16(uh[0:2]) != uint16(uaddr.Port) || binary.BigEndian.Uint16(uh[2:4]) != 50001 {
			continue
		}
		if string(uh[8:]) != "ping-nat64" {
			t.Fatalf("bad echo %q", uh[8:])
		}
		if !net.IP(ip[8:24]).Equal(n6WKP) || !net.IP(ip[24:40]).Equal(n6ULA) {
			t.Fatalf("bad UDP addrs %v -> %v", net.IP(ip[8:24]), net.IP(ip[24:40]))
		}
		return
	}
}

func TestNAT64Passthrough(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	room := &Room{Clients: make(map[*Client]bool), Ctx: ctx, Cancel: cancel, MacToIP: make(map[string]net.IP)}
	room.NAT64 = newNat64Engine(ctx.Done())
	// On-link / LL / multicast / non-WKP GUA: untouched.
	cases := []net.IP{
		net.ParseIP("fd00:4::9").To16(),
		net.ParseIP("fe80::1").To16(),
		net.ParseIP("ff02::1").To16(),
		net.ParseIP("2001:db8::1").To16(),
	}
	for _, dst := range cases {
		f := mkIP6(t, gwMAC6, n6ULA, dst, 6, make([]byte, 20))
		if handleNAT64(f, nil, room) {
			t.Fatalf("should not translate dst %v", dst)
		}
	}
	// Non-echo ICMPv6 to WKP (e.g. type 1 dest-unreach): not translated.
	nonEcho := append([]byte{1, 0, 0, 0, 0, 0, 0, 0}, []byte("0123456789ABCDEF")...)
	f := mkIP6(t, gwMAC6, n6ULA, n6WKP, 58, nonEcho)
	if handleNAT64(f, nil, room) {
		t.Fatal("non-echo ICMP must fall through")
	}
}

func mkPing6(t *testing.T, srcIP, dstIP net.IP, id, seq uint16, data []byte) []byte {
	t.Helper()
	pl := make([]byte, 8+len(data))
	pl[0], pl[1] = 128, 0
	binary.BigEndian.PutUint16(pl[4:6], id)
	binary.BigEndian.PutUint16(pl[6:8], seq)
	copy(pl[8:], data)
	cs := ip6UpperSum(srcIP, dstIP, 58, pl)
	if cs == 0 {
		cs = 0xFFFF
	}
	binary.BigEndian.PutUint16(pl[2:4], cs)
	return mkIP6(t, gwMAC6, srcIP, dstIP, 58, pl)
}

func readPing6Reply(t *testing.T, c *websocket.Conn, id, seq uint16, want []byte, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		f := wsRead(t, c, time.Until(deadline))
		if f == nil {
			t.Fatal("no ping reply")
		}
		if len(f) < 14+40+8 || f[12] != 0x86 || f[13] != 0xDD {
			continue
		}
		ip := f[14:]
		if ip[0]>>4 != 6 || ip[6] != 58 {
			continue
		}
		ln := int(binary.BigEndian.Uint16(ip[4:6]))
		th := ip[40 : 40+ln]
		if len(th) < 8 || th[0] != 129 || th[1] != 0 {
			continue
		}
		if ip6UpperSum(ip[8:24], ip[24:40], 58, th) != 0 {
			t.Fatal("bad echo-reply checksum")
		}
		if binary.BigEndian.Uint16(th[4:6]) != id || binary.BigEndian.Uint16(th[6:8]) != seq {
			continue
		}
		if string(th[8:]) != string(want) {
			t.Fatalf("bad echo data %q", th[8:])
		}
		if !net.IP(ip[8:24]).Equal(n6WKP) || !net.IP(ip[24:40]).Equal(n6ULA) {
			t.Fatalf("bad ping addrs %v -> %v", net.IP(ip[8:24]), net.IP(ip[24:40]))
		}
		return
	}
	t.Fatal("timeout waiting for ping reply")
}

func TestNAT64Ping(t *testing.T) {
	url, _, cleanup := withNAT64Server(t)
	defer cleanup()
	c := wsDial(t, url)
	defer c.Close()

	data := []byte("helloping")
	if err := c.WriteMessage(websocket.BinaryMessage, mkPing6(t, n6ULA, n6WKP, 0x1234, 7, data)); err != nil {
		t.Fatal(err)
	}
	readPing6Reply(t, c, 0x1234, 7, data, 10*time.Second)
}

type pingReply struct {
	id   uint16
	seq  uint16
	data []byte
}

// collectPingReplies reads echo replies until want of them arrive or the
// deadline passes, returning whatever was collected (no Fatal on timeout,
// so callers can report exact counts for the NAT64 ICMP regression).
func collectPingReplies(t *testing.T, c *websocket.Conn, want int, timeout time.Duration) []pingReply {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var out []pingReply
	for len(out) < want && time.Now().Before(deadline) {
		f := wsRead(t, c, time.Until(deadline))
		if f == nil {
			break
		}
		if len(f) < 14+40+8 || f[12] != 0x86 || f[13] != 0xDD {
			continue
		}
		ip := f[14:]
		if ip[0]>>4 != 6 || ip[6] != 58 {
			continue
		}
		ln := int(binary.BigEndian.Uint16(ip[4:6]))
		th := ip[40 : 40+ln]
		if len(th) < 8 || th[0] != 129 || th[1] != 0 {
			continue
		}
		if ip6UpperSum(ip[8:24], ip[24:40], 58, th) != 0 {
			t.Fatal("bad echo-reply checksum")
		}
		if !net.IP(ip[8:24]).Equal(n6WKP) || !net.IP(ip[24:40]).Equal(n6ULA) {
			t.Fatalf("bad ping addrs %v -> %v", net.IP(ip[8:24]), net.IP(ip[24:40]))
		}
		out = append(out, pingReply{
			id:   binary.BigEndian.Uint16(th[4:6]),
			seq:  binary.BigEndian.Uint16(th[6:8]),
			data: append([]byte{}, th[8:]...),
		})
	}
	return out
}

// TestNAT64ICMPSecondEcho is the regression for the 1-of-2 NAT64 ICMP loss:
// a guest ping6 (fixed identifier, incrementing sequence) must get EVERY
// echo reply, not only the first. Sequential same-id/different-seq.
func TestNAT64ICMPSecondEcho(t *testing.T) {
	url, _, cleanup := withNAT64Server(t)
	defer cleanup()
	c := wsDial(t, url)
	defer c.Close()

	if err := c.WriteMessage(websocket.BinaryMessage, mkPing6(t, n6ULA, n6WKP, 0x1234, 7, []byte("first-echo"))); err != nil {
		t.Fatal(err)
	}
	got := collectPingReplies(t, c, 1, 5*time.Second)
	if len(got) != 1 || got[0].id != 0x1234 || got[0].seq != 7 || string(got[0].data) != "first-echo" {
		t.Fatalf("first echo: got %v replies %+v", len(got), got)
	}
	if err := c.WriteMessage(websocket.BinaryMessage, mkPing6(t, n6ULA, n6WKP, 0x1234, 8, []byte("second-echo"))); err != nil {
		t.Fatal(err)
	}
	got = collectPingReplies(t, c, 1, 5*time.Second)
	if len(got) != 1 {
		t.Fatalf("second echo LOST: got %d replies, want 1 (id=0x1234 seq=8)", len(got))
	}
	if got[0].id != 0x1234 || got[0].seq != 8 || string(got[0].data) != "second-echo" {
		t.Fatalf("second echo wrong id/seq/data: %+v", got[0])
	}
}

// TestNAT64ICMPDifferentID: different identifiers create separate flows;
// both replies must arrive (proves the breaking dimension is seq within
// one flow, not flow creation).
func TestNAT64ICMPDifferentID(t *testing.T) {
	url, _, cleanup := withNAT64Server(t)
	defer cleanup()
	c := wsDial(t, url)
	defer c.Close()

	if err := c.WriteMessage(websocket.BinaryMessage, mkPing6(t, n6ULA, n6WKP, 0x1111, 1, []byte("alpha-id1"))); err != nil {
		t.Fatal(err)
	}
	if err := c.WriteMessage(websocket.BinaryMessage, mkPing6(t, n6ULA, n6WKP, 0x2222, 2, []byte("bravo-id2"))); err != nil {
		t.Fatal(err)
	}
	got := collectPingReplies(t, c, 2, 5*time.Second)
	if len(got) != 2 {
		t.Fatalf("different-id echoes: got %d replies, want 2: %+v", len(got), got)
	}
	seen := map[uint16]pingReply{}
	for _, r := range got {
		seen[r.id] = r
	}
	if r, ok := seen[0x1111]; !ok || r.seq != 1 || string(r.data) != "alpha-id1" {
		t.Fatalf("missing/wrong reply id=0x1111: %+v (all: %+v)", r, got)
	}
	if r, ok := seen[0x2222]; !ok || r.seq != 2 || string(r.data) != "bravo-id2" {
		t.Fatalf("missing/wrong reply id=0x2222: %+v (all: %+v)", r, got)
	}
}

// TestNAT64ICMPInterleavedEchoes: both requests in flight before any reply
// is read (same id, seq 1 then 2). Both must complete with correct id/seq.
func TestNAT64ICMPInterleavedEchoes(t *testing.T) {
	url, _, cleanup := withNAT64Server(t)
	defer cleanup()
	c := wsDial(t, url)
	defer c.Close()

	if err := c.WriteMessage(websocket.BinaryMessage, mkPing6(t, n6ULA, n6WKP, 0x3344, 1, []byte("inflight-1"))); err != nil {
		t.Fatal(err)
	}
	if err := c.WriteMessage(websocket.BinaryMessage, mkPing6(t, n6ULA, n6WKP, 0x3344, 2, []byte("inflight-2"))); err != nil {
		t.Fatal(err)
	}
	got := collectPingReplies(t, c, 2, 5*time.Second)
	if len(got) != 2 {
		t.Fatalf("interleaved echoes: got %d replies, want 2: %+v", len(got), got)
	}
	seen := map[uint16]pingReply{}
	for _, r := range got {
		seen[r.seq] = r
	}
	if r, ok := seen[1]; !ok || r.id != 0x3344 || string(r.data) != "inflight-1" {
		t.Fatalf("missing/wrong reply seq=1: %+v (all: %+v)", r, got)
	}
	if r, ok := seen[2]; !ok || r.id != 0x3344 || string(r.data) != "inflight-2" {
		t.Fatalf("missing/wrong reply seq=2: %+v (all: %+v)", r, got)
	}
}

// TestNAT64ICMPRetransmitSameEcho: identical (id,seq,data) sent twice
// sequentially (retransmit-like) must answer both times.
func TestNAT64ICMPRetransmitSameEcho(t *testing.T) {
	url, _, cleanup := withNAT64Server(t)
	defer cleanup()
	c := wsDial(t, url)
	defer c.Close()

	for round := 1; round <= 2; round++ {
		if err := c.WriteMessage(websocket.BinaryMessage, mkPing6(t, n6ULA, n6WKP, 0x4444, 9, []byte("retransmit"))); err != nil {
			t.Fatal(err)
		}
		got := collectPingReplies(t, c, 1, 5*time.Second)
		if len(got) != 1 || got[0].id != 0x4444 || got[0].seq != 9 || string(got[0].data) != "retransmit" {
			t.Fatalf("retransmit round %d: got %d replies %+v", round, len(got), got)
		}
	}
}

// --- DNS64 ---

func startFakeDNS(t *testing.T) (string, func()) {
	t.Helper()
	mux := dns.NewServeMux()
	mux.HandleFunc("a-only.test.", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: "a-only.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.ParseIP("192.0.2.1").To4(),
		})
		w.WriteMsg(m)
	})
	mux.HandleFunc("both.test.", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, q := range r.Question {
			switch q.Qtype {
			case dns.TypeA:
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: "both.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   net.ParseIP("192.0.2.2").To4(),
				})
			case dns.TypeAAAA:
				m.Answer = append(m.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: "both.test.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300},
					AAAA: net.ParseIP("2001:db8::2").To16(),
				})
			}
		}
		w.WriteMsg(m)
	})
	mux.HandleFunc("highttl.test.", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: "highttl.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 3600},
			A:   net.ParseIP("192.0.2.9").To4(),
		})
		w.WriteMsg(m)
	})
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go srv.ActivateAndServe()
	return pc.LocalAddr().String(), func() {
		testDNSServer = ""
		srv.Shutdown()
	}
}

func dnsQueryFrame(t *testing.T, name string, qtype uint16, sport uint16) []byte {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	q, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return mkUDPseg(t, n6ULA, gwULA, sport, 53, q)
}

func readDNSReply(t *testing.T, c *websocket.Conn, sport uint16, timeout time.Duration) *dns.Msg {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		f := wsRead(t, c, time.Until(deadline))
		if f == nil {
			t.Fatal("no DNS reply")
		}
		if len(f) < 14+40+8 || f[12] != 0x86 || f[13] != 0xDD {
			continue
		}
		ip := f[14:]
		if ip[0]>>4 != 6 || ip[6] != 17 {
			continue
		}
		ln := int(binary.BigEndian.Uint16(ip[4:6]))
		uh := ip[40 : 40+ln]
		if ip6UpperSum(ip[8:24], ip[24:40], 17, uh) != 0 {
			t.Fatal("bad DNS UDP checksum")
		}
		if binary.BigEndian.Uint16(uh[0:2]) != 53 || binary.BigEndian.Uint16(uh[2:4]) != sport {
			continue
		}
		if !net.IP(ip[8:24]).Equal(gwULA) || !net.IP(ip[24:40]).Equal(n6ULA) {
			continue
		}
		m := new(dns.Msg)
		if err := m.Unpack(uh[8:]); err != nil {
			t.Fatal(err)
		}
		return m
	}
	t.Fatal("timeout")
	return nil
}

func TestDNS64Synthesize(t *testing.T) {
	url, _, cleanup := withNAT64Server(t)
	defer cleanup()
	addr, stopDNS := startFakeDNS(t)
	defer stopDNS()
	testDNSServer = addr
	defer func() { testDNSServer = "" }()

	c := wsDial(t, url)
	defer c.Close()

	if err := c.WriteMessage(websocket.BinaryMessage, dnsQueryFrame(t, "a-only.test.", dns.TypeAAAA, 53001)); err != nil {
		t.Fatal(err)
	}
	resp := readDNSReply(t, c, 53001, 10*time.Second)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode=%d", resp.Rcode)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("want 1 synthesized AAAA, got %d", len(resp.Answer))
	}
	a, ok := resp.Answer[0].(*dns.AAAA)
	if !ok {
		t.Fatalf("not AAAA: %v", resp.Answer[0])
	}
	want := append(append([]byte{}, nat64Prefix[:12]...), 192, 0, 2, 1)
	if !a.AAAA.Equal(net.IP(want)) {
		t.Fatalf("bad synthesized addr %v", a.AAAA)
	}
	if a.Hdr.Ttl != 300 {
		t.Fatalf("bad TTL %d", a.Hdr.Ttl)
	}
}

func TestDNS64Passthrough(t *testing.T) {
	url, _, cleanup := withNAT64Server(t)
	defer cleanup()
	addr, stopDNS := startFakeDNS(t)
	defer stopDNS()
	testDNSServer = addr
	defer func() { testDNSServer = "" }()

	c := wsDial(t, url)
	defer c.Close()

	// AAAA exists upstream: proxied verbatim, no synthesis.
	if err := c.WriteMessage(websocket.BinaryMessage, dnsQueryFrame(t, "both.test.", dns.TypeAAAA, 53002)); err != nil {
		t.Fatal(err)
	}
	resp := readDNSReply(t, c, 53002, 10*time.Second)
	if len(resp.Answer) != 1 {
		t.Fatalf("want 1 answer, got %d", len(resp.Answer))
	}
	a, ok := resp.Answer[0].(*dns.AAAA)
	if !ok || !a.AAAA.Equal(net.ParseIP("2001:db8::2")) {
		t.Fatalf("not proxied: %v", resp.Answer)
	}

	// A queries proxy as A records.
	if err := c.WriteMessage(websocket.BinaryMessage, dnsQueryFrame(t, "a-only.test.", dns.TypeA, 53003)); err != nil {
		t.Fatal(err)
	}
	resp = readDNSReply(t, c, 53003, 10*time.Second)
	if len(resp.Answer) != 1 {
		t.Fatalf("want 1 A answer, got %d", len(resp.Answer))
	}
	if _, ok := resp.Answer[0].(*dns.A); !ok {
		t.Fatalf("not A: %v", resp.Answer[0])
	}
}

func TestDNS64TTLClamp(t *testing.T) {
	url, _, cleanup := withNAT64Server(t)
	defer cleanup()
	addr, stopDNS := startFakeDNS(t)
	defer stopDNS()
	testDNSServer = addr
	defer func() { testDNSServer = "" }()

	c := wsDial(t, url)
	defer c.Close()

	if err := c.WriteMessage(websocket.BinaryMessage, dnsQueryFrame(t, "highttl.test.", dns.TypeAAAA, 53004)); err != nil {
		t.Fatal(err)
	}
	resp := readDNSReply(t, c, 53004, 10*time.Second)
	if len(resp.Answer) != 1 {
		t.Fatalf("want 1 answer, got %d", len(resp.Answer))
	}
	a, ok := resp.Answer[0].(*dns.AAAA)
	if !ok {
		t.Fatalf("not AAAA: %v", resp.Answer[0])
	}
	if a.Hdr.Ttl != 600 {
		t.Fatalf("TTL not clamped: %d", a.Hdr.Ttl)
	}
	want := append(append([]byte{}, nat64Prefix[:12]...), 192, 0, 2, 9)
	if !a.AAAA.Equal(net.IP(want)) {
		t.Fatalf("bad synthesized addr %v", a.AAAA)
	}
}

// --- NAT64 IPv6 MTU / MSS clamp regressions ---
//
// Regression for the round-4 Pi 3B wedge: NAT64 translated IPv4
// MSS-1460 segments verbatim into IPv6, emitting 1520-byte IP packets
// (1534-byte Ethernet frames). Linux smsc95xx_rx_fixup discards any RX
// frame whose status size exceeds ETH_FRAME_LEN+12 (1530) AND drops the
// rest of the turbo URB batch, wedging Pi 3B guests (and real Pi 3B
// hardware through this gateway). The gateway advertises a 1500-byte
// IPv6 link MTU (RA MTU option; createConfig MTU 1500), so IPv6-bound
// TCP payload is capped at MSS 1440: 40 (IPv6) + 20 (TCP) + 1440 = 1500
// IP bytes = 1514-byte Ethernet frames. No emitted frame may exceed
// that, on either the host->guest data path or a direct send.

func patternBytes(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*31 + int(seed))
	}
	return b
}

// mkTCPSYNWithMSS builds a guest SYN carrying an MSS option.
func mkTCPSYNWithMSS(t *testing.T, srcIP, dstIP net.IP, sport, dport uint16, seq uint32, mss uint16) []byte {
	t.Helper()
	th := make([]byte, 24)
	binary.BigEndian.PutUint16(th[0:2], sport)
	binary.BigEndian.PutUint16(th[2:4], dport)
	binary.BigEndian.PutUint32(th[4:8], seq)
	th[12], th[13] = 0x60, 0x02 // 24-byte header, SYN
	binary.BigEndian.PutUint16(th[14:16], 8192)
	th[20], th[21] = 2, 4
	binary.BigEndian.PutUint16(th[22:24], mss)
	cs := ip6UpperSum(srcIP, dstIP, 6, th)
	if cs == 0 {
		cs = 0xFFFF
	}
	binary.BigEndian.PutUint16(th[16:18], cs)
	return mkIP6(t, gwMAC6, srcIP, dstIP, 6, th)
}

// startTCPBlobServer accepts one connection at a time, writes blob,
// then (if probeLen > 0) reports the next probeLen bytes the peer
// sends on probeCh; otherwise it drains until EOF.
func startTCPBlobServer(t *testing.T, blob []byte, probeLen int) (uint16, <-chan []byte, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	probeCh := make(chan []byte, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if _, err := c.Write(blob); err != nil {
					return
				}
				if probeLen > 0 {
					buf := make([]byte, probeLen)
					n, _ := io.ReadFull(c, buf)
					probeCh <- append([]byte{}, buf[:n]...)
					return
				}
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port), probeCh, func() { ln.Close() }
}

// nat64Handshake sends a guest SYN advertising guestMSS and returns
// the SYN-ACK, asserting the gateway advertises MSS 1440 and the
// SYN-ACK itself fits the 1500-byte IPv6 MTU.
func nat64Handshake(t *testing.T, c *websocket.Conn, sport, dport uint16, isn uint32, guestMSS uint16) *tcpSeg {
	t.Helper()
	syn := mkTCPSYNWithMSS(t, n6ULA, n6WKP, sport, dport, isn, guestMSS)
	if err := c.WriteMessage(websocket.BinaryMessage, syn); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	var sa *tcpSeg
	for {
		sa = readSeg(t, c, time.Until(deadline))
		if sa.flags&0x12 == 0x12 {
			break
		}
	}
	if sa.frameLen > 1514 || sa.ipLen > 1500 {
		t.Fatalf("SYN-ACK over IPv6 MTU: frame %d B, ip %d B (want <=1514/<=1500)", sa.frameLen, sa.ipLen)
	}
	if !sa.hasMSS || sa.mss != 1440 {
		t.Fatalf("SYN-ACK MSS option = %d (present=%v), want 1440", sa.mss, sa.hasMSS)
	}
	if sa.ack != isn+1 {
		t.Fatalf("bad SYN-ACK ack=%x want %x", sa.ack, isn+1)
	}
	if !sa.src.Equal(n6WKP) || !sa.dst.Equal(n6ULA) {
		t.Fatalf("bad SYN-ACK addrs %v -> %v", sa.src, sa.dst)
	}
	ack := mkTCPseg(t, n6ULA, n6WKP, sport, dport, isn+1, sa.seq+1, 0x10, nil)
	if err := c.WriteMessage(websocket.BinaryMessage, ack); err != nil {
		t.Fatal(err)
	}
	return sa
}

// collectDataSegments reads segments until want payload bytes have
// arrived (checksums are validated by readSeg), returning every
// segment seen plus the concatenated payload.
func collectDataSegments(t *testing.T, c *websocket.Conn, want int, timeout time.Duration) ([]*tcpSeg, []byte) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var segs []*tcpSeg
	var data []byte
	for len(data) < want {
		if time.Now().After(deadline) {
			t.Fatalf("timeout: got %d/%d payload bytes in %d segments", len(data), want, len(segs))
		}
		s := readSeg(t, c, time.Until(deadline))
		segs = append(segs, s)
		data = append(data, s.payload...)
	}
	return segs, data
}

// assertSegmentsWithinMTU checks the invariants every emitted segment
// must satisfy: Ethernet frame <=1514 B, IP <=1500 B, payload <=maxSeg,
// and data segments contiguous in sequence starting at firstSeq.
func assertSegmentsWithinMTU(t *testing.T, segs []*tcpSeg, firstSeq uint32, maxSeg int) {
	t.Helper()
	expect := firstSeq
	for i, s := range segs {
		if s.frameLen > 1514 || s.ipLen > 1500 {
			t.Fatalf("seg %d (flags=%#x payload=%d): frame=%d B ip=%d B exceeds IPv6 MTU (frame<=1514 ip<=1500); the 1534 B pattern wedges smsc95xx guests",
				i, s.flags, len(s.payload), s.frameLen, s.ipLen)
		}
		if len(s.payload) > maxSeg {
			t.Fatalf("seg %d payload %d B > max %d B", i, len(s.payload), maxSeg)
		}
		if len(s.payload) > 0 {
			if s.seq != expect {
				t.Fatalf("seg %d seq=%x, want contiguous %x", i, s.seq, expect)
			}
			expect += uint32(len(s.payload))
		}
	}
}

// TestNAT64TCPUpstreamNeverExceedsIPv6MTU is the Pi 3B wedge regression:
// a host IPv4 peer sending at MSS 1460 (one 5000-byte write; loopback
// MSS is far larger) must reach the guest only in <=1440-byte payload
// IPv6 segments (Ethernet <=1514), never the verbatim 1520/1534 pattern.
func TestNAT64TCPUpstreamNeverExceedsIPv6MTU(t *testing.T) {
	url, _, cleanup := withNAT64Server(t)
	defer cleanup()
	blob := patternBytes(5000, 7)
	dport, _, stopSrv := startTCPBlobServer(t, blob, 0)
	defer stopSrv()

	c := wsDial(t, url)
	defer c.Close()

	const isn = 0x22334455
	// Guest advertises the IPv4-style MSS 1460 it would use on IPv4;
	// the gateway's link cap (1440) must still win on the wire.
	sa := nat64Handshake(t, c, 41001, dport, isn, 1460)

	segs, data := collectDataSegments(t, c, len(blob), 10*time.Second)
	if !bytes.Equal(data, blob) {
		t.Fatalf("data corrupted: got %d bytes, first diff at %d", len(data), func() int {
			for i := range blob {
				if i >= len(data) || data[i] != blob[i] {
					return i
				}
			}
			return -1
		}())
	}
	assertSegmentsWithinMTU(t, segs, sa.seq+1, 1440)
}

// TestNAT64TCPGuestMSSClampsSegmentation covers the reverse negotiation:
// a guest advertising a small MSS in its SYN must receive segments no
// larger than that MSS, and guest->host stream bytes must pass through
// the proxy untruncated (this gateway is a stream proxy, so the v4 side
// is the host kernel socket — no packet-level v6->v4 segment is emitted).
func TestNAT64TCPGuestMSSClampsSegmentation(t *testing.T) {
	url, _, cleanup := withNAT64Server(t)
	defer cleanup()
	blob := patternBytes(2000, 11)
	probe := patternBytes(3000, 23)
	dport, probeCh, stopSrv := startTCPBlobServer(t, blob, len(probe))
	defer stopSrv()

	c := wsDial(t, url)
	defer c.Close()

	const isn = 0x33445566
	sa := nat64Handshake(t, c, 41002, dport, isn, 512)

	segs, data := collectDataSegments(t, c, len(blob), 10*time.Second)
	if !bytes.Equal(data, blob) {
		t.Fatalf("data corrupted: got %d bytes want %d", len(data), len(blob))
	}
	assertSegmentsWithinMTU(t, segs, sa.seq+1, 512)

	// Reverse: guest sends 3000 bytes in 1000-byte segments (within the
	// gateway-advertised 1440); the host peer must receive all of it,
	// in order, through the proxy stream.
	var gseq uint32 = isn + 1
	for off := 0; off < len(probe); off += 1000 {
		end := off + 1000
		seg := mkTCPseg(t, n6ULA, n6WKP, 41002, dport, gseq, sa.seq+1+uint32(len(blob)), 0x18, probe[off:end])
		if err := c.WriteMessage(websocket.BinaryMessage, seg); err != nil {
			t.Fatal(err)
		}
		gseq += 1000
	}
	select {
	case got := <-probeCh:
		if !bytes.Equal(got, probe) {
			t.Fatalf("guest->host stream truncated/corrupt: got %d bytes want %d", len(got), len(probe))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("guest->host probe never arrived at host peer")
	}
}

// withCapturedClient exposes the server-side Client so a test can call
// the gateway's segment sender directly and observe the frames.
func withCapturedClient(t *testing.T) (string, *Room, chan *Client, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	room := &Room{Clients: make(map[*Client]bool), Ctx: ctx, Cancel: cancel, MacToIP: make(map[string]net.IP)}
	room.NAT64 = newNat64Engine(ctx.Done())
	srvCh := make(chan *Client, 1)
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
		srvCh <- cl
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				return
			}
		}
	}))
	return "ws" + strings.TrimPrefix(srv.URL, "http"), room, srvCh, func() { cancel(); srv.Close() }
}

// TestSendTCPSegSplitsOversizedPayloadForIPv6MTU proves the sender itself
// segments an oversized payload (3000 B with FIN) into MTU-sized pieces
// with correct sequence progression, FIN only on the last piece, ack
// preserved, and valid checksums (readSeg) — regardless of how large a
// single upstream read was.
func TestSendTCPSegSplitsOversizedPayloadForIPv6MTU(t *testing.T) {
	url, room, srvCh, cleanup := withCapturedClient(t)
	defer cleanup()
	c := wsDial(t, url)
	defer c.Close()

	var srvCl *Client
	select {
	case srvCl = <-srvCh:
	case <-time.After(5 * time.Second):
		t.Fatal("server-side client never registered")
	}

	payload := patternBytes(3000, 5)
	room.NAT64.sendTCPSeg(room, srvCl, n6MAC, n6WKP, n6ULA, 443, 41003, 1000, 2000, 0x19, payload, false)

	segs, data := collectDataSegments(t, c, len(payload), 10*time.Second)
	if !bytes.Equal(data, payload) {
		t.Fatalf("segmented data corrupted: got %d bytes", len(data))
	}
	var dataSegs []*tcpSeg
	for _, s := range segs {
		if len(s.payload) > 0 {
			dataSegs = append(dataSegs, s)
		}
	}
	if len(dataSegs) != 3 {
		t.Fatalf("want 3 segments for 3000 B at MSS 1440, got %d", len(dataSegs))
	}
	wantLens := []int{1440, 1440, 120}
	wantFrames := []int{1514, 1514, 194}
	wantSeqs := []uint32{1000, 2440, 3880}
	wantFlags := []byte{0x18, 0x18, 0x19} // FIN rides only the last piece
	for i, s := range dataSegs {
		if len(s.payload) != wantLens[i] || s.frameLen != wantFrames[i] {
			t.Fatalf("seg %d payload/frame = %d/%d, want %d/%d", i, len(s.payload), s.frameLen, wantLens[i], wantFrames[i])
		}
		if s.seq != wantSeqs[i] || s.ack != 2000 {
			t.Fatalf("seg %d seq/ack = %x/%x, want %x/2000", i, s.seq, s.ack, wantSeqs[i])
		}
		if s.flags != wantFlags[i] {
			t.Fatalf("seg %d flags = %#x, want %#x", i, s.flags, wantFlags[i])
		}
		if !s.src.Equal(n6WKP) || !s.dst.Equal(n6ULA) {
			t.Fatalf("seg %d addrs %v -> %v", i, s.src, s.dst)
		}
	}
	assertSegmentsWithinMTU(t, segs, 1000, 1440)
}

// --- NAT64 UDP / DNS64 IPv6 MTU regressions (round 6) ---
//
// Round 5 capped TCP at MSS 1440 but left non-TCP synthetic replies
// able to exceed the advertised 1500-byte IPv6 MTU: the generic UDP
// upstream read into a 2048-byte buffer and emitted the translation
// verbatim (a 1800-byte host datagram becomes a 1848-byte IPv6 packet),
// and DNS64 packed answers of unbounded size. On a Pi 3B guest the
// smsc95xx driver batch-drops any RX frame over ETH_FRAME_LEN+12
// (1530 B Ethernet) plus the rest of its turbo URB batch, so one
// oversized UDP reply wedges more than itself.
//
// Policy chosen (see sendUDPToGuest in nat64.go): IPv6 fragmentation
// at the owning (NAT64 UDP) layer. A translated datagram over the
// 1500-byte IP MTU is emitted as RFC 8200 fragments, each <=1500 B IP
// (<=1514 B Ethernet, smsc95xx-safe), reassembling byte-identical in
// the guest stack (Linux reassembles; a guest that sent the query
// <=MTU can still legitimately receive a larger reply, e.g. DNS).
// DNS64 replies take the same path rather than TC truncation: this
// gateway has no TCP DNS64 service for the guest ULA resolver (only
// UDP/53 to the ULA is claimed in handleNAT64; TCP to the ULA falls
// through to the IPv4-only VN), so a TC retry would strand the guest
// whereas IP fragmentation is transparent. Ping replies are bounded
// by construction (the host/IP layer mirrors the guest's own echo
// data, which arrived <=MTU) and are guarded by a drop-if-oversize
// assert in pingUpstreamLoop instead of fragmentation.
//
// The tests below assert, on the wire the guest sees: every emitted
// frame <=1514 B Ethernet / <=1500 B IP, fragments share one
// identification with 8-byte-aligned non-final chunks, and the
// reassembled UDP payload is byte-identical to the host datagram.

// startUDPBigReplyServer replies to any datagram with a fixed-size
// pattern reply (size = len(reply)), independent of the request.
func startUDPBigReplyServer(t *testing.T, reply []byte) (*net.UDPAddr, func()) {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			_, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pc.WriteToUDP(reply, addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr), func() { pc.Close() }
}

type reassembledUDP struct {
	upper     []byte // UDP header + payload, reassembled (or the single datagram)
	ipLens    []int  // IP total length of every emitted packet
	frames    int    // emitted Ethernet frames for this datagram
	fragments int    // 0 if unfragmented, else the fragment count
}

// readUDPReplyMTU reads frames from the guest WS until one UDP
// datagram (sport/dport) is complete, reassembling IPv6 fragments
// test-side. It fails the test on any frame over the 1500-byte IP
// MTU, on misaligned fragments, or on a bad reassembled checksum.
func readUDPReplyMTU(t *testing.T, c *websocket.Conn, wantSport, wantDport uint16, wantSrc, wantDst net.IP, timeout time.Duration) reassembledUDP {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var buf []byte
	total := -1
	var fragID uint32
	var out reassembledUDP
	for time.Now().Before(deadline) {
		f := wsRead(t, c, time.Until(deadline))
		if f == nil {
			t.Fatal("no UDP reply frame")
		}
		if len(f) < 14+40 {
			continue
		}
		ipLen := 40 + int(binary.BigEndian.Uint16(f[18:20]))
		if ipLen > 1500 || len(f) > 1514 {
			t.Fatalf("oversized frame toward guest: Ethernet %d B, IP %d B (MTU 1500/1514); smsc95xx batch-drop pattern", len(f), ipLen)
		}
		if f[12] != 0x86 || f[13] != 0xDD || f[14]>>4 != 6 {
			continue
		}
		ip := f[14:]
		if !net.IP(ip[8:24]).Equal(wantSrc) || !net.IP(ip[24:40]).Equal(wantDst) {
			continue
		}
		plen := int(binary.BigEndian.Uint16(ip[4:6]))
		if 40+plen != ipLen || len(ip) < 40+plen {
			continue
		}
		payload := ip[40 : 40+plen]
		out.ipLens = append(out.ipLens, ipLen)
		out.frames++
		switch ip[6] {
		case 17: // unfragmented UDP
			out.upper = append([]byte{}, payload...)
			out.fragments = 0
		case 44: // IPv6 Fragment header
			if len(payload) < 8 {
				t.Fatalf("short fragment header (%d B)", len(payload))
			}
			if payload[0] != 17 {
				t.Fatalf("fragment next-header = %d, want 17 (UDP)", payload[0])
			}
			fv := binary.BigEndian.Uint16(payload[2:4])
			off := int(fv>>3) * 8
			more := fv&1 == 1
			id := binary.BigEndian.Uint32(payload[4:8])
			if out.fragments == 0 && total < 0 {
				fragID = id
			}
			if id != fragID {
				t.Fatalf("fragment identification changed mid-datagram: %#x != %#x", id, fragID)
			}
			chunk := payload[8:]
			if more && len(chunk)%8 != 0 {
				t.Fatalf("non-final fragment chunk %d B not a multiple of 8", len(chunk))
			}
			if end := off + len(chunk); end > len(buf) {
				nb := make([]byte, end)
				copy(nb, buf)
				buf = nb
			}
			copy(buf[off:], chunk)
			out.fragments++
			if !more {
				total = off + len(chunk)
			}
			if total < 0 || len(buf) < total {
				continue
			}
			out.upper = buf[:total]
		default:
			continue
		}
		if len(out.upper) < 8 {
			t.Fatalf("short UDP datagram (%d B)", len(out.upper))
		}
		// Checksum is computed over the reassembled upper-layer payload.
		if ip6UpperSum(ip[8:24], ip[24:40], 17, out.upper) != 0 {
			t.Fatal("bad reassembled UDP checksum")
		}
		if binary.BigEndian.Uint16(out.upper[0:2]) != wantSport || binary.BigEndian.Uint16(out.upper[2:4]) != wantDport {
			continue // some other datagram; keep reading (upper reset below by next frames)
		}
		return out
	}
	t.Fatalf("timeout: no complete UDP reply (fragments=%d)", out.fragments)
	return out
}

// TestNAT64UDPReplyNeverExceedsIPv6MTU: an 1800-byte host UDP reply
// (over the 1452-byte unfragmented data cap) must reach the guest
// only as <=1500-byte-IP fragments reassembling byte-identical.
func TestNAT64UDPReplyNeverExceedsIPv6MTU(t *testing.T) {
	url, _, cleanup := withNAT64Server(t)
	defer cleanup()
	want := patternBytes(1800, 7)
	uaddr, stopSrv := startUDPBigReplyServer(t, want)
	defer stopSrv()

	c := wsDial(t, url)
	defer c.Close()

	dgram := mkUDPseg(t, n6ULA, n6WKP, 50011, uint16(uaddr.Port), []byte("give-me-1800"))
	if err := c.WriteMessage(websocket.BinaryMessage, dgram); err != nil {
		t.Fatal(err)
	}
	got := readUDPReplyMTU(t, c, uint16(uaddr.Port), 50011, n6WKP, n6ULA, 10*time.Second)
	if got.fragments != 2 {
		t.Fatalf("want 2 fragments for 1808 B UDP over 1500 MTU, got %d (frames=%d ipLens=%v)", got.fragments, got.frames, got.ipLens)
	}
	if len(got.upper) != 8+1800 {
		t.Fatalf("reassembled UDP = %d B, want %d", len(got.upper), 8+1800)
	}
	if !bytes.Equal(got.upper[8:], want) {
		t.Fatalf("reassembled payload differs from host datagram (first diff at %d)", func() int {
			for i := range want {
				if got.upper[8+i] != want[i] {
					return i
				}
			}
			return -1
		}())
	}
}

// TestNAT64UDPExactMTUReplyStaysSingleDatagram: a reply whose IPv6
// IP length is exactly 1500 (1452 B data + 8 B UDP + 40 B IPv6) must
// stay one unfragmented datagram — fragmentation only above the cap.
func TestNAT64UDPExactMTUReplyStaysSingleDatagram(t *testing.T) {
	url, _, cleanup := withNAT64Server(t)
	defer cleanup()
	want := patternBytes(1452, 3)
	uaddr, stopSrv := startUDPBigReplyServer(t, want)
	defer stopSrv()

	c := wsDial(t, url)
	defer c.Close()

	dgram := mkUDPseg(t, n6ULA, n6WKP, 50012, uint16(uaddr.Port), []byte("give-me-1452"))
	if err := c.WriteMessage(websocket.BinaryMessage, dgram); err != nil {
		t.Fatal(err)
	}
	got := readUDPReplyMTU(t, c, uint16(uaddr.Port), 50012, n6WKP, n6ULA, 10*time.Second)
	if got.fragments != 0 || got.frames != 1 {
		t.Fatalf("exact-MTU reply fragmented/split: fragments=%d frames=%d ipLens=%v", got.fragments, got.frames, got.ipLens)
	}
	if got.ipLens[0] != 1500 {
		t.Fatalf("IP len = %d, want exactly 1500", got.ipLens[0])
	}
	if !bytes.Equal(got.upper[8:], want) {
		t.Fatalf("payload corrupted (%d B)", len(got.upper))
	}
}

// startFakeDNSBig serves name "big.test." with nA A records, so the
// DNS64-synthesized AAAA answer packs well past the 1452-byte UDP
// data cap that fits the 1500-byte link MTU unfragmented.
func startFakeDNSBig(t *testing.T, nA int) (string, func()) {
	t.Helper()
	mux := dns.NewServeMux()
	mux.HandleFunc("big.test.", func(w dns.ResponseWriter, r *dns.Msg) {
		// Answer A records for any qtype (like the a-only fixture): the
		// AAAA exchange then succeeds with no AAAA RRtype, so DNS64
		// falls back to its A exchange and synthesizes — no silent-drop
		// upstream timeout in between.
		m := new(dns.Msg)
		m.SetReply(r)
		for i := 0; i < nA; i++ {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: "big.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.IPv4(192, 0, 2, byte(i+1)).To4(),
			})
		}
		w.WriteMsg(m)
	})
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go srv.ActivateAndServe()
	return pc.LocalAddr().String(), func() {
		testDNSServer = ""
		srv.Shutdown()
	}
}

// TestDNS64OversizedAnswerNeverExceedsIPv6MTU: a DNS64-synthesized
// answer packing past the link MTU must reach the guest only as
// <=1500-byte-IP fragments reassembling to the complete DNS message
// (all synthesized answers, guest TXID, no TC truncation — see the
// policy comment above: no TCP DNS64 path exists for a TC retry).
func TestDNS64OversizedAnswerNeverExceedsIPv6MTU(t *testing.T) {
	url, _, cleanup := withNAT64Server(t)
	defer cleanup()
	addr, stopDNS := startFakeDNSBig(t, 80)
	defer stopDNS()
	testDNSServer = addr
	defer func() { testDNSServer = "" }()

	c := wsDial(t, url)
	defer c.Close()

	qm := new(dns.Msg)
	qm.SetQuestion("big.test.", dns.TypeAAAA)
	// EDNS0 4096 (as a modern stub sends): without it the upstream
	// exchange truncates at 512/TC and miekg retries over TCP, so the
	// synthesized answer would never be built. With it the upstream
	// A answer arrives whole and DNS64 synthesizes >MTU bytes.
	qm.SetEdns0(4096, false)
	qm.Id = 0x530B
	qb, err := qm.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.WriteMessage(websocket.BinaryMessage, mkUDPseg(t, n6ULA, gwULA, 53011, 53, qb)); err != nil {
		t.Fatal(err)
	}
	got := readUDPReplyMTU(t, c, 53, 53011, gwULA, n6ULA, 10*time.Second)
	if got.fragments < 1 {
		t.Fatalf("oversized DNS64 answer was not fragmented (frames=%d ipLens=%v) — packed answer must exceed one MTU", got.frames, got.ipLens)
	}
	m := new(dns.Msg)
	if err := m.Unpack(got.upper[8:]); err != nil {
		t.Fatalf("reassembled DNS64 answer does not unpack: %v", err)
	}
	if m.Truncated {
		t.Fatalf("DNS64 answer TC-truncated; policy is IP fragmentation (no TCP DNS64 retry path)")
	}
	if len(m.Answer) != 80 {
		t.Fatalf("want 80 synthesized AAAA answers after reassembly, got %d", len(m.Answer))
	}
	if m.Id != 0x530B {
		t.Fatalf("guest TXID not restored on fragmented DNS64 reply: got %#x", m.Id)
	}
	if len(m.Question) != 1 || m.Question[0].Name != "big.test." || m.Question[0].Qtype != dns.TypeAAAA {
		t.Fatalf("bad DNS64 question: %v", m.Question)
	}
	for i, rr := range m.Answer {
		a, ok := rr.(*dns.AAAA)
		if !ok {
			t.Fatalf("answer %d not AAAA: %T", i, rr)
		}
		want := append(append([]byte{}, nat64Prefix[:12]...), 192, 0, 2, byte(i+1))
		if !a.AAAA.Equal(net.IP(want)) {
			t.Fatalf("answer %d = %v, want synthesized %v", i, a.AAAA, net.IP(want))
		}
	}
}
