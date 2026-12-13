package main

// Round-7 regressions for the host->board UDP forward (handleUDPProxy ->
// injectToVN): the host read buffer used to be built into a single
// ~2090-byte IPv4 frame and written onto the VN pipe — over the 1500-byte
// link MTU, the smsc95xx batch-drop class that wedged Pi 3B guests for
// NAT64. Oversized datagrams must now leave the gateway only as IPv4
// fragments of <=1500-byte IP packets (guest stacks reassemble), never
// as one >MTU frame, and a host datagram larger than the old 2048-byte
// read buffer must arrive intact (the buffer now covers the largest
// possible UDP datagram, so socket reads never truncate).

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

// udpFwdTestRoom returns a Room whose VN pipe is a loopback; the other
// end is where the test reads the length-prefixed frames injectToVN
// writes (the end gVisor would consume in production).
func udpFwdTestRoom(t *testing.T) (*Room, net.Conn) {
	t.Helper()
	a, b, err := connLoopback()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	room := &Room{
		SessionId: "udpforward-test",
		Clients:   make(map[*Client]bool),
		MacToIP:   make(map[string]net.IP),
		PipeToVN:  b,
	}
	return room, a
}

func readPipeFrame(t *testing.T, c net.Conn, timeout time.Duration) ([]byte, error) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(timeout))
	var n uint32
	if err := binary.Read(c, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

type udpFwdFrag struct {
	id       uint16
	more     bool
	offBytes int
	payload  []byte // IP payload (a slice of the UDP datagram)
	src, dst net.IP
}

func parseIPv4Frag(t *testing.T, frame []byte) udpFwdFrag {
	t.Helper()
	if len(frame) < 14+20 {
		t.Fatalf("frame too short: %d B", len(frame))
	}
	if ft := binary.BigEndian.Uint16(frame[12:14]); ft != 0x0800 {
		t.Fatalf("ethertype %#x, want IPv4", ft)
	}
	ip := frame[14:]
	if ip[0] != 0x45 {
		t.Fatalf("IP version/IHL = %#x, want 0x45", ip[0])
	}
	total := int(binary.BigEndian.Uint16(ip[2:4]))
	if total != len(ip) {
		t.Fatalf("IP total length %d != frame IP bytes %d", total, len(ip))
	}
	if ip[9] != 17 {
		t.Fatalf("IP protocol %d, want UDP(17)", ip[9])
	}
	// Header checksum must verify (sum including the field == 0xFFFF).
	sum := uint32(0)
	for i := 0; i < 20; i += 2 {
		sum += uint32(ip[i])<<8 | uint32(ip[i+1])
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	if sum != 0xFFFF {
		t.Fatalf("bad IPv4 header checksum (folded %#x)", sum)
	}
	fo := binary.BigEndian.Uint16(ip[6:8])
	return udpFwdFrag{
		id:       binary.BigEndian.Uint16(ip[4:6]),
		more:     fo&0x2000 != 0,
		offBytes: int(fo&0x1FFF) * 8,
		payload:  ip[20:],
		src:      net.IP(append([]byte(nil), ip[12:16]...)),
		dst:      net.IP(append([]byte(nil), ip[16:20]...)),
	}
}

// reassembleUDP places fragments by offset and returns the UDP datagram.
func reassembleUDP(t *testing.T, frags []udpFwdFrag) []byte {
	t.Helper()
	end := 0
	for i, fr := range frags {
		if fr.offBytes != end {
			t.Fatalf("frag %d offset = %d, want contiguous %d", i, fr.offBytes, end)
		}
		if fr.more && i == len(frags)-1 {
			t.Fatal("last fragment still has MF set")
		}
		if !fr.more && i != len(frags)-1 {
			t.Fatalf("frag %d MF clear before the last fragment", i)
		}
		end += len(fr.payload)
	}
	if len(frags) > 1 {
		id := frags[0].id
		for i, fr := range frags {
			if fr.id != id {
				t.Fatalf("frag %d ID = %d, want shared %d", i, fr.id, id)
			}
		}
		// Non-final fragments carry a multiple of 8 bytes.
		for i, fr := range frags[:len(frags)-1] {
			if len(fr.payload)%8 != 0 {
				t.Fatalf("frag %d payload %d B not a multiple of 8", i, len(fr.payload))
			}
		}
	}
	d := make([]byte, 0, end)
	for _, fr := range frags {
		d = append(d, fr.payload...)
	}
	return d
}

func verifyUDPChecksum(t *testing.T, src, dst net.IP, dgram []byte) {
	t.Helper()
	sum := uint32(0)
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(b[i])<<8 | uint32(b[i+1])
		}
		if len(b)&1 != 0 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(src.To4())
	add(dst.To4())
	sum += uint32(len(dgram))
	sum += 17
	add(dgram)
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	if sum != 0xFFFF {
		t.Fatalf("bad UDP checksum over reassembled datagram (folded %#x)", sum)
	}
}

func udpFwdPattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i%251 + 1)
	}
	return b
}

// TestInjectToVNWithinMTU pins the emit bound for every size class:
// no frame entering the VN pipe may exceed 1514 B (1500 MTU + Ethernet),
// oversized datagrams arrive as reassembly-able fragments that
// reconstruct the exact UDP datagram (ports, length, checksum, data).
func TestInjectToVNWithinMTU(t *testing.T) {
	const sport = 40123
	for _, n := range []int{100, 1472, 1473, 2000, 5000} {
		payload := udpFwdPattern(n)
		room, rd := udpFwdTestRoom(t)
		errCh := make(chan error, 1)
		go func() {
			errCh <- injectToVN(room, "02:00:00:00:00:07", "192.168.4.42", sport, payload)
		}()
		wantFrags := (n + 8 + 1479) / 1480 // ceil((8+n)/1480)
		if n+8 <= 1480 {
			wantFrags = 1
		}
		var frags []udpFwdFrag
		for i := 0; i < wantFrags; i++ {
			frame, err := readPipeFrame(t, rd, 3*time.Second)
			if err != nil {
				t.Fatalf("payload %d: reading frag %d/%d: %v", n, i+1, wantFrags, err)
			}
			if len(frame) > 1514 {
				t.Fatalf("payload %d: frag %d frame = %d B > 1514 (over the 1500 MTU)", n, i, len(frame))
			}
			frags = append(frags, parseIPv4Frag(t, frame))
		}
		if err := <-errCh; err != nil {
			t.Fatalf("payload %d: injectToVN: %v", n, err)
		}
		// Nothing extra may follow on the pipe.
		if extra, err := readPipeFrame(t, rd, 300*time.Millisecond); err == nil {
			t.Fatalf("payload %d: unexpected extra %d B frame", n, len(extra))
		}
		for _, fr := range frags {
			if !fr.src.Equal(net.IPv4(192, 168, 4, 1)) || !fr.dst.Equal(net.IPv4(192, 168, 4, 42)) {
				t.Fatalf("payload %d: frag addrs %s -> %s, want 192.168.4.1 -> 192.168.4.42", n, fr.src, fr.dst)
			}
		}
		d := reassembleUDP(t, frags)
		if len(d) != 8+n {
			t.Fatalf("payload %d: reassembled datagram = %d B, want %d", n, len(d), 8+n)
		}
		if got := binary.BigEndian.Uint16(d[0:2]); got != sport {
			t.Fatalf("payload %d: UDP sport = %d, want %d", n, got, sport)
		}
		if got := binary.BigEndian.Uint16(d[2:4]); got != 5683 {
			t.Fatalf("payload %d: UDP dport = %d, want 5683", n, got)
		}
		if got := int(binary.BigEndian.Uint16(d[4:6])); got != 8+n {
			t.Fatalf("payload %d: UDP length field = %d, want %d", n, got, 8+n)
		}
		if !bytes.Equal(d[8:], payload) {
			t.Fatalf("payload %d: reassembled data differs from input", n)
		}
		verifyUDPChecksum(t, frags[0].src, frags[0].dst, d)
	}
}

// TestInjectToVNRejectsUnrepresentablePayload pins the direct-caller
// bound: a payload past the 16-bit UDP length field is refused (and
// nothing is written to the pipe) instead of wrapping the length field.
func TestInjectToVNRejectsUnrepresentablePayload(t *testing.T) {
	room, rd := udpFwdTestRoom(t)
	if err := injectToVN(room, "02:00:00:00:00:07", "192.168.4.42", 40123, make([]byte, udpFwdMaxPayload+1)); err == nil {
		t.Fatal("injectToVN accepted a payload past the max UDP length")
	}
	if frame, err := readPipeFrame(t, rd, 300*time.Millisecond); err == nil {
		t.Fatalf("rejected payload still emitted a %d B frame", len(frame))
	}
}

// TestUDPForwardOversizeDatagramIntact drives the real socket path:
// a 3000-byte host datagram (past both the MTU and the old 2048-byte
// read buffer) must reach the pipe fragmented, complete, and with no
// frame over 1514 B.
func TestUDPForwardOversizeDatagramIntact(t *testing.T) {
	const targetIP = "192.168.4.99"
	room, rd := udpFwdTestRoom(t)

	saddr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	uconn, err := net.ListenUDP("udp", saddr)
	if err != nil {
		t.Fatal(err)
	}
	uport := uconn.LocalAddr().(*net.UDPAddr).Port
	key := udpFwdKey(nil, targetIP) // shared scope, as the old IP-only key
	udpFwdMu.Lock()
	udpFwdListeners[key] = &udpFwdListener{uconn: uconn, uport: uport, room: room, mac: "02:00:00:00:00:07", key: key, targetIP: targetIP}
	udpFwdMu.Unlock()
	done := make(chan struct{})
	go func() {
		handleUDPProxy(uconn, key)
		close(done)
	}()
	defer func() {
		uconn.Close()
		<-done
		udpFwdMu.Lock()
		delete(udpFwdListeners, key)
		udpFwdMu.Unlock()
	}()

	sent := udpFwdPattern(3000)
	cconn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: uport})
	if err != nil {
		t.Fatal(err)
	}
	defer cconn.Close()
	if _, err := cconn.Write(sent); err != nil {
		t.Fatal(err)
	}

	const wantFrags = 3 // ceil((8+3000)/1480)
	var frags []udpFwdFrag
	for i := 0; i < wantFrags; i++ {
		frame, err := readPipeFrame(t, rd, 2*time.Second)
		if err != nil {
			t.Fatalf("frag %d/%d never arrived (%d frames seen): %v", i+1, wantFrags, len(frags), err)
		}
		if len(frame) > 1514 {
			t.Fatalf("frag %d frame = %d B > 1514 (over the 1500 MTU)", i, len(frame))
		}
		frags = append(frags, parseIPv4Frag(t, frame))
	}
	d := reassembleUDP(t, frags)
	if !bytes.Equal(d[8:], sent) {
		t.Fatalf("reassembled payload = %d B, want the intact %d B host datagram", len(d)-8, len(sent))
	}
	verifyUDPChecksum(t, frags[0].src, frags[0].dst, d)
	fmt.Printf("udp-forward oversize: %d B host datagram -> %d IP fragments, all <=1514 B\n", len(sent), len(frags))
}
