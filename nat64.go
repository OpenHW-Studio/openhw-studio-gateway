package main

// Userspace NAT64 + DNS64 for guest IPv6 egress.
//
// The gVisor VN behind each room is IPv4-only, so guest IPv6 packets with
// off-link destinations would otherwise die in the pipe. This engine
// translates them to host IPv4 (kernel sockets do the v4 work, so no root
// or raw sockets are needed):
//
//   - TCP/UDP to 64:ff9b::/96 (WELL-KNOWN NAT64 prefix): stateful
//     address+port mapping guest-ULA <-> host socket, full handshake
//     proxying for TCP (SYN/SYN-ACK/ACK, seq/ack translation, FIN/RST).
//   - ICMPv6 echo to 64:ff9b::/96: translated to host ICMPv4 echo via
//     unprivileged ping sockets (SOCK_DGRAM IPPROTO_ICMP, no root/raw;
//     works where ping_group_range permits, e.g. loopback + internet
//     hosts that answer ping). Per-(guest,ID,dst) sockets, echo ID/seq
//     preserved, replies unicast to the mapping owner.
//   - DNS64: UDP (and proxied pass-through for TCP) port 53 addressed to
//     the gateway ULA fd00:4::1. AAAA answers pass through; A-only names
//     get synthesized AAAA records in 64:ff9b::/96 (RFC 6147, first-order:
//     all A records mapped, TTL clamped).
//   - Anything else (link-local, multicast, on-link fd00:4::/64, gateway
//     addresses) is NOT translated and falls through to the previous
//     path (room broadcast + gVisor, i.e. same as before).
//
// Reverse traffic is unicast to the mapping owner's WS client. Mappings
// are room-scoped and die with the room context. No internet is needed
// for the unit tests: they run against loopback servers addressed via
// 64:ff9b::7f00:1 (127.0.0.1).

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/miekg/dns"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

var (
	// nat64Prefix is 64:ff9b::/96 in 16-byte form.
	nat64Prefix = net.IP([]byte{0x00, 0x64, 0xFF, 0x9B, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	nat64PreLen = 12
	dns64TTLMax = uint32(600)
)

const (
	tcpStateDialing = iota
	tcpStateEstab
	tcpStateFinGuest // guest FIN seen, still relaying host->guest
	tcpStateFinHost  // host EOF seen, FIN sent, awaiting guest FIN
)

// Link MTU advertised to guests on the IPv6 side (RA MTU option in
// ipv6.go/icmpv6.go; createConfig MTU 1500 in main.go). An IPv4
// segment at MSS 1460 has IP total 1500; translated verbatim to IPv6
// (40-byte header vs IPv4's 20) it becomes 1520-byte IP / 1534-byte
// Ethernet — over MTU, and Linux smsc95xx_rx_fixup discards any RX
// frame whose status size exceeds ETH_FRAME_LEN+12 (1530) plus the
// rest of its turbo URB batch, wedging Pi 3B guests (and real Pi 3B
// hardware through this gateway). So IPv6-bound TCP payload is capped
// at MSS 1440: 40 (IPv6) + 20 (TCP) + 1440 = 1500 IP bytes, i.e.
// 1514-byte Ethernet frames.
const (
	nat64LinkMTU         = 1500
	nat64IPv6HeaderLen   = 40
	nat64TCPHeaderLen    = 20
	nat64TCPOptionHdrLen = 24                                                    // TCP header length when the MSS option is present
	nat64TCPMSS          = nat64LinkMTU - nat64IPv6HeaderLen - nat64TCPHeaderLen // 1440
	nat64UDPHeaderLen    = 8
	// nat64MaxUDPPayload is the largest UDP data payload that fits the
	// link MTU unfragmented: 40 (IPv6) + 8 (UDP) + 1452 = 1500 IP bytes.
	nat64MaxUDPPayload = nat64LinkMTU - nat64IPv6HeaderLen - nat64UDPHeaderLen // 1452
	// nat64FragChunk is the largest fragment payload (after the 8-byte
	// fragment header) that fits the MTU. Non-final chunks must be a
	// multiple of 8 bytes (fragment offsets are in 8-byte units), hence
	// 1448 rather than 1452.
	nat64FragChunk = 1448
)

type nat64TCP struct {
	guestMAC  net.HardwareAddr
	guestIP   net.IP
	guestPort uint16
	dstIP6    net.IP
	dstPort   uint16
	owner     *Client
	conn      *net.TCPConn
	mu        sync.Mutex
	state     int
	peerISN   uint32
	iss       uint32
	rcvNxt    uint32 // next guest seq we expect
	sndNxt    uint32 // next seq we send
	lastUse   time.Time
	// peerMSS is the MSS the guest advertised in its SYN (0 = none
	// seen). It caps gateway->guest segment payload together with the
	// link cap: see sendLimit.
	peerMSS uint16
}

// sendLimit is the max TCP payload per segment toward this guest:
// the guest-advertised MSS when it is tighter, else the IPv6 link
// MSS (1440). A guest advertising more than the link allows (e.g.
// an IPv4-style 1460) is capped at the link MSS.
func (m *nat64TCP) sendLimit() int {
	if m.peerMSS > 0 && int(m.peerMSS) < nat64TCPMSS {
		return int(m.peerMSS)
	}
	return nat64TCPMSS
}

type nat64UDP struct {
	guestMAC  net.HardwareAddr
	guestIP   net.IP
	guestPort uint16
	dstIP6    net.IP
	dstPort   uint16
	owner     *Client
	pc        *net.UDPConn
	lastUse   time.Time
	done      chan struct{}
}

// One ICMP echo flow (guest-ULA, ID, WKP-dst): an unprivileged ping
// socket bound to the translated v4 destination. The kernel REWRITES
// the echo ID on unprivileged sockets (per-socket identifier, visible in
// our own probes: payload 0x1234 -> reply 0x129a/0x129b... varying per
// socket), so replies are matched by SEQ within this flow's socket.
// Outstanding echoes are tracked per sequence (pending): a guest ping6
// reuses one identifier with incrementing sequences, so freezing the
// first seq (the old single id/seq fields) dropped every later reply —
// the 1-of-2 NAT64 ICMP loss. The guest's ID/seq/data pass through
// verbatim into the v6 echo reply.
type pingPending struct {
	id    uint16
	count int // identical echoes in flight (retransmits reuse a seq)
}

type nat64Ping struct {
	guestMAC net.HardwareAddr
	guestIP  net.IP
	dstIP6   net.IP
	owner    *Client
	pc       *icmp.PacketConn
	lastUse  time.Time
	done     chan struct{}
	mu       sync.Mutex // guards pending
	pending  map[uint16]pingPending
}

type Nat64Engine struct {
	mu      sync.Mutex
	tcp     map[string]*nat64TCP
	udp     map[string]*nat64UDP
	ping    map[string]*nat64Ping
	ctxDone <-chan struct{}
	// fragID is the IPv6 fragment identification counter (atomic).
	// Identification must be unique per (src, dst, next-header) within
	// a guest's reassembly lifetime; a wrapping counter seeded from
	// the clock at engine creation keeps concurrent datagrams apart.
	fragID uint32
}

func newNat64Engine(ctxDone <-chan struct{}) *Nat64Engine {
	return &Nat64Engine{
		tcp:     make(map[string]*nat64TCP),
		udp:     make(map[string]*nat64UDP),
		ping:    make(map[string]*nat64Ping),
		ctxDone: ctxDone,
		fragID:  uint32(time.Now().UnixNano()),
	}
}

func tcpKey(s6 net.IP, sp uint16, d6 net.IP, dp uint16) string {
	return "T" + string(s6.To16()) + string([]byte{byte(sp >> 8), byte(sp)}) +
		string(d6.To16()) + string([]byte{byte(dp >> 8), byte(dp)})
}

func udpKey(s6 net.IP, sp uint16, d6 net.IP, dp uint16) string {
	return "U" + string(s6.To16()) + string([]byte{byte(sp >> 8), byte(sp)}) +
		string(d6.To16()) + string([]byte{byte(dp >> 8), byte(dp)})
}

func pingKey(s6 net.IP, id uint16, d6 net.IP) string {
	return "P" + string(s6.To16()) + string([]byte{byte(id >> 8), byte(id)}) +
		string(d6.To16())
}

func inWKP(ip net.IP) bool {
	ip = ip.To16()
	if ip == nil {
		return false
	}
	for i := 0; i < nat64PreLen; i++ {
		if ip[i] != nat64Prefix[i] {
			return false
		}
	}
	return true
}

func wkpToV4(ip net.IP) net.IP {
	ip = ip.To16()
	if ip == nil || !inWKP(ip) {
		return nil
	}
	return net.IPv4(ip[12], ip[13], ip[14], ip[15])
}

func isV6LinkLocal(ip net.IP) bool {
	ip = ip.To16()
	return ip != nil && ip[0] == 0xFE && ip[1]&0xC0 == 0x80
}

func isV6Multicast(ip net.IP) bool {
	ip = ip.To16()
	return ip != nil && ip[0] == 0xFF
}

func isV6OnLink(ip net.IP) bool {
	return isV6OnLinkPre(ip, ip6Pre)
}

func isV6OnLinkPre(ip net.IP, pre []byte) bool {
	ip = ip.To16()
	if ip == nil || len(pre) < 8 {
		return false
	}
	for i := 0; i < 8; i++ {
		if ip[i] != pre[i] {
			return false
		}
	}
	return true
}

// ip6UpperSum is the TCP/UDP-over-IPv6 pseudo-header checksum.
func ip6UpperSum(src, dst net.IP, proto byte, payload []byte) uint16 {
	s := ip6PseudoSum(src, dst, proto, len(payload))
	for i := 0; i+1 < len(payload); i += 2 {
		s += uint32(payload[i])<<8 | uint32(payload[i+1])
	}
	if len(payload)&1 != 0 {
		s += uint32(payload[len(payload)-1]) << 8
	}
	for s>>16 != 0 {
		s = (s & 0xFFFF) + (s >> 16)
	}
	return uint16(^s & 0xFFFF)
}

func ip6PseudoSum(src, dst net.IP, proto byte, ln int) uint32 {
	s := uint32(0)
	sb, db := src.To16(), dst.To16()
	for i := 0; i < 16; i += 2 {
		s += uint32(sb[i])<<8 | uint32(sb[i+1])
		s += uint32(db[i])<<8 | uint32(db[i+1])
	}
	s += uint32(ln)
	s += uint32(proto)
	return s
}

// buildIP6Reply lays out a full ETH frame addressed to the guest.
func buildIP6Reply(guestMAC net.HardwareAddr, guestIP, srcIP net.IP, nxt byte, hop byte, payload []byte) []byte {
	f := make([]byte, 14+40+len(payload))
	copy(f[0:], guestMAC)
	copy(f[6:], gwMAC6)
	f[12], f[13] = 0x86, 0xDD
	f[14] = 0x60
	binary.BigEndian.PutUint16(f[18:], uint16(len(payload)))
	f[20], f[21] = nxt, hop
	copy(f[22:], srcIP.To16())
	copy(f[38:], guestIP.To16())
	copy(f[54:], payload)
	return f
}

// sendUDPToGuest emits one UDP datagram (header+data, checksum already
// over the whole datagram in uh) toward a guest, never exceeding the
// advertised 1500-byte IPv6 link MTU.
//
// Policy — fragment at IPv6 level (RFC 8200 §4.5), at this owning
// layer, for every NAT64 UDP path (generic upstream replies and
// DNS64 answers). Why not drop+ICMPv6 Packet Too Big, and why not
// DNS TC truncation for the DNS64 path:
//
//   - These datagrams are replies to guest queries the guest sent
//     within the MTU; replies can legitimately be larger (a host UDP
//     peer is under no IPv6-MTU constraint, and a synthesized DNS64
//     answer can pack past it). Fragmentation delivers them intact:
//     Linux guests reassemble, and every fragment is <=1500 B IP /
//     <=1514 B Ethernet, so the smsc95xx batch-drop (frame status
//     size >1530) can never trigger. A PTB drop would instead depend
//     on the guest sender/application doing PMTU discovery — most
//     UDP applications ignore ICMP errors and simply time out.
//   - DNS TC truncation was considered because handleDNS64 already
//     parses/packs DNS. It was rejected on evidence in this codebase:
//     there is no TCP DNS64 service for the guest resolver —
//     handleNAT64 claims only UDP/53 to the gateway ULA, so a guest
//     TCP retry to the ULA falls through to the IPv4-only VN and
//     strands resolution. (A DNS server on a real 1500-MTU Ethernet
//     likewise relies on IP fragmentation for >MTU UDP answers when
//     the requester advertises a larger EDNS size.) Fragmentation is
//     transparent to both paths through this one helper.
//
// The checksum stays valid: it is computed once over the unfragmented
// datagram by the caller, and fragmentation does not alter the
// upper-layer payload the guest reassembles before verifying it.
func (e *Nat64Engine) sendUDPToGuest(room *Room, owner *Client, guestMAC net.HardwareAddr, guestIP, srcIP net.IP, uh []byte) {
	if len(uh) <= nat64LinkMTU-nat64IPv6HeaderLen {
		sendToOwner(room, owner, buildIP6Reply(guestMAC, guestIP, srcIP, 17, 64, uh))
		return
	}
	id := atomic.AddUint32(&e.fragID, 1)
	for off := 0; off < len(uh); {
		end := off + nat64FragChunk
		if end > len(uh) {
			end = len(uh)
		}
		more := end < len(uh)
		frag := make([]byte, 8+end-off)
		frag[0] = 17 // original next-header (UDP) in every fragment header
		// Bytes 2-3: fragment offset (13 bits, 8-byte units) | Res(2) | M(1).
		// uh is one UDP datagram, so off/8 always fits the 13-bit field.
		v := uint16(off/8) << 3
		if more {
			v |= 1
		}
		binary.BigEndian.PutUint16(frag[2:4], v)
		binary.BigEndian.PutUint32(frag[4:8], id)
		copy(frag[8:], uh[off:end])
		sendToOwner(room, owner, buildIP6Reply(guestMAC, guestIP, srcIP, 44, 64, frag))
		off = end
	}
}

func sendToOwner(room *Room, owner *Client, frame []byte) {
	room.Lock()
	_, ok := room.Clients[owner]
	room.Unlock()
	if !ok {
		return
	}
	owner.WriteMutex.Lock()
	owner.Conn.WriteMessage(websocket.BinaryMessage, frame)
	owner.WriteMutex.Unlock()
}

// parseV6 splits an ETH frame into IP6 addrs + upper-layer payload.
// Returns ok=false for non-IPv6 or short frames. Unlike
// parseV6Transport it accepts any next-header (TCP/UDP/ICMPv6).
func parseV6(msg []byte) (src, dst net.IP, nxt byte, th []byte, ok bool) {
	if len(msg) < 14+40+8 {
		return nil, nil, 0, nil, false
	}
	if binary.BigEndian.Uint16(msg[12:14]) != 0x86DD {
		return nil, nil, 0, nil, false
	}
	ip6 := msg[14:]
	if ip6[0]>>4 != 6 {
		return nil, nil, 0, nil, false
	}
	nxt = ip6[6]
	plen := int(binary.BigEndian.Uint16(ip6[4:6]))
	if len(msg) < 14+40+plen {
		return nil, nil, 0, nil, false
	}
	src = net.IP(append([]byte{}, ip6[8:24]...))
	dst = net.IP(append([]byte{}, ip6[24:40]...))
	th = msg[54 : 54+plen]
	return src, dst, nxt, th, true
}

// parseV6Transport splits an ETH frame into IP6 addrs + transport header.
// Returns ok=false for non-IPv6, short frames, or extension headers
// (lwIP guests never emit those; fall through to the old path).
func parseV6Transport(msg []byte) (src, dst net.IP, nxt byte, th []byte, ok bool) {
	src, dst, nxt, th, ok = parseV6(msg)
	if !ok {
		return nil, nil, 0, nil, false
	}
	if nxt != 6 && nxt != 17 {
		return nil, nil, 0, nil, false
	}
	return src, dst, nxt, th, true
}

// handleNAT64 translates guest->internet IPv6 TCP/UDP/ICMP-echo
// (WKP destinations) and gateway-ULA DNS64 queries. Returns true if
// consumed (caller must skip the gVisor uplink); room-local traffic
// returns false untouched.
func handleNAT64(msg []byte, client *Client, room *Room) bool {
	src6, dst6, nxt, th, ok := parseV6(msg)
	if !ok {
		return false
	}
	if room.NAT64 == nil {
		return false
	}
	guestMAC := net.HardwareAddr(append([]byte{}, msg[6:12]...))

	ulaip := roomV6ULA(room)
	// DNS64: UDP port 53 to the gateway ULA only (never hijack peers).
	// For isolated sbc- rooms that is the room's per-session ULA.
	if nxt == 17 && dst6.Equal(ulaip) {
		if len(th) >= 8 && binary.BigEndian.Uint16(th[2:4]) == 53 {
			return room.NAT64.handleDNS64(msg, guestMAC, src6, th, client, room)
		}
		return false
	}

	// Room-local destinations keep the old path.
	if isV6Multicast(dst6) || isV6LinkLocal(dst6) || isV6OnLinkPre(dst6, roomV6Prefix8(room)) ||
		dst6.Equal(gwLL) || dst6.Equal(ulaip) {
		return false
	}
	if !inWKP(dst6) {
		return false
	}
	dst4 := wkpToV4(dst6)
	if dst4 == nil {
		return false
	}
	switch nxt {
	case 17:
		return room.NAT64.handleUDP(msg, guestMAC, src6, dst6, dst4, th, client, room)
	case 6:
		return room.NAT64.handleTCP(msg, guestMAC, src6, dst6, dst4, th, client, room)
	case 58:
		return room.NAT64.handlePing(msg, guestMAC, src6, dst6, dst4, th, client, room)
	}
	return false
}

// ---- ICMP echo (ping) ----

// handlePing translates ICMPv6 echo requests to WKP destinations into
// ICMPv4 echo via an unprivileged ping socket (SOCK_DGRAM IPPROTO_ICMP:
// no root, no raw sockets). Non-echo or short ICMP falls through to the
// old path (returns false); echo requests are always consumed (true).
func (e *Nat64Engine) handlePing(msg []byte, guestMAC net.HardwareAddr, src6, dst6, dst4 net.IP, th []byte, client *Client, room *Room) bool {
	if len(th) < 8 || th[0] != 128 || th[1] != 0 {
		return false
	}
	id := binary.BigEndian.Uint16(th[4:6])
	seq := binary.BigEndian.Uint16(th[6:8])
	data := append([]byte{}, th[8:]...)
	key := pingKey(src6, id, dst6)

	e.mu.Lock()
	m, ok := e.ping[key]
	if !ok {
		pc, err := icmp.ListenPacket("udp4", "0.0.0.0")
		if err != nil {
			e.mu.Unlock()
			fmt.Printf("[NAT64] ping listen: %v\n", err)
			return true // consumed: guest retransmits, drop is safer than broadcast
		}
		m = &nat64Ping{
			guestMAC: append(net.HardwareAddr{}, guestMAC...), guestIP: append(net.IP{}, src6...),
			dstIP6: append(net.IP{}, dst6...),
			owner:  client, pc: pc, lastUse: time.Now(), done: make(chan struct{}),
			pending: make(map[uint16]pingPending),
		}
		e.ping[key] = m
		e.mu.Unlock()
		go e.pingUpstreamLoop(room, key, m, dst4.To4())
	} else {
		m.lastUse = time.Now()
		m.owner = client
		e.mu.Unlock()
	}
	// Register before writing: a loopback reply can race the write
	// returning, and the upstream loop matches replies against pending
	// seqs. Every echo (new seq, interleaved seq, or same-seq
	// retransmit) gets its own pending entry so no reply is dropped
	// for carrying a different sequence than the flow's first echo.
	m.mu.Lock()
	pend := m.pending[seq]
	pend.id = id
	pend.count++
	m.pending[seq] = pend
	m.mu.Unlock()
	out := icmp.Message{
		Type: ipv4.ICMPTypeEcho, Code: 0,
		Body: &icmp.Echo{ID: int(id), Seq: int(seq), Data: data},
	}
	wb, err := out.Marshal(nil)
	if err != nil {
		fmt.Printf("[NAT64] ping marshal: %v\n", err)
		return true
	}
	n, err := m.pc.WriteTo(wb, &net.UDPAddr{IP: dst4.To4()})
	if err != nil {
		fmt.Printf("[NAT64] ping write %v: %v\n", dst4, err)
		return true
	}
	_ = n
	return true
}

func (e *Nat64Engine) pingUpstreamLoop(room *Room, key string, m *nat64Ping, dst4 net.IP) {
	defer m.pc.Close()
	rb := make([]byte, 2048)
	for {
		select {
		case <-e.ctxDone:
			return
		case <-m.done:
			return
		default:
		}
		m.pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, addr, err := m.pc.ReadFrom(rb)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			fmt.Printf("[NAT64] ping read: %v\n", err)
			e.mu.Lock()
			delete(e.ping, key)
			e.mu.Unlock()
			return
		}
		// Only accept replies from the translated destination.
		// NOTE: unprivileged ping sockets report the peer as
		// 127.0.0.1:0 without port info; v6-mapped forms may also
		// appear, so compare loosely (v4 == v4-mapped-v6).
		if ua, ok := addr.(*net.UDPAddr); !ok || !ua.IP.Equal(dst4) {
			continue
		}
		rm, err := icmp.ParseMessage(1, rb[:n])
		if err != nil {
			continue
		}
		if rm.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		echo, ok := rm.Body.(*icmp.Echo)
		if !ok {
			continue
		}
		// NOTE: the kernel rewrites the echo ID on unprivileged ping
		// sockets (per-socket identifier), so match on SEQ against the
		// pending echoes registered by handlePing, not the flow's first
		// seq. Consuming the entry means a stray/duplicate reply for a
		// seq nobody awaits is dropped instead of misdelivered.
		rseq := uint16(echo.Seq)
		m.mu.Lock()
		pend, awaiting := m.pending[rseq]
		if awaiting {
			if pend.count <= 1 {
				delete(m.pending, rseq)
			} else {
				pend.count--
				m.pending[rseq] = pend
			}
		}
		m.mu.Unlock()
		if !awaiting {
			continue
		}
		// Re-wrap as ICMPv6 echo reply (type 129) with the GUEST's
		// original ID/seq for this echo (not the kernel-rewritten ID).
		reply := make([]byte, 8+len(echo.Data))
		reply[0], reply[1] = 129, 0
		binary.BigEndian.PutUint16(reply[4:6], pend.id)
		binary.BigEndian.PutUint16(reply[6:8], rseq)
		copy(reply[8:], echo.Data)
		cs := ip6UpperSum(m.dstIP6, m.guestIP, 58, reply)
		if cs == 0 {
			cs = 0xFFFF
		}
		binary.BigEndian.PutUint16(reply[2:4], cs)
		// Ping replies are <=MTU by construction: echo.Data mirrors the
		// guest's own echo request, which arrived within the link MTU.
		// Assert that bound instead of fragmenting ICMP: if a host ever
		// returned more, drop+log (the guest retransmits) rather than
		// emit an oversized frame toward it.
		if len(reply) > nat64LinkMTU-nat64IPv6HeaderLen {
			fmt.Printf("[NAT64] dropping oversized ICMPv6 echo reply (%d B IP payload > %d max) to %v\n",
				len(reply), nat64LinkMTU-nat64IPv6HeaderLen, m.guestIP)
			continue
		}
		frame := buildIP6Reply(m.guestMAC, m.guestIP, m.dstIP6, 58, 64, reply)
		// Snapshot owner under e.mu: handlePing rewrites it under the
		// same lock, so an unlocked read here races (found by -race).
		e.mu.Lock()
		m.lastUse = time.Now()
		owner := m.owner
		e.mu.Unlock()
		sendToOwner(room, owner, frame)
	}
}

// ---- UDP ----

func (e *Nat64Engine) handleUDP(msg []byte, guestMAC net.HardwareAddr, src6, dst6, dst4 net.IP, th []byte, client *Client, room *Room) bool {
	if len(th) < 8 {
		return true
	}
	sport := binary.BigEndian.Uint16(th[0:2])
	dport := binary.BigEndian.Uint16(th[2:4])
	ulen := int(binary.BigEndian.Uint16(th[4:6]))
	if ulen < 8 || ulen > len(th) {
		return true
	}
	payload := append([]byte{}, th[8:ulen]...)
	key := udpKey(src6, sport, dst6, dport)

	e.mu.Lock()
	m, ok := e.udp[key]
	if !ok {
		raddr := &net.UDPAddr{IP: dst4, Port: int(dport)}
		pc, err := net.DialUDP("udp4", nil, raddr)
		if err != nil {
			e.mu.Unlock()
			fmt.Printf("[NAT64] UDP dial %v:%d: %v\n", dst4, dport, err)
			return true
		}
		m = &nat64UDP{
			guestMAC: append(net.HardwareAddr{}, guestMAC...), guestIP: append(net.IP{}, src6...),
			guestPort: sport, dstIP6: append(net.IP{}, dst6...), dstPort: dport,
			owner: client, pc: pc, lastUse: time.Now(), done: make(chan struct{}),
		}
		e.udp[key] = m
		e.mu.Unlock()
		go e.udpUpstreamLoop(room, key, m)
	} else {
		m.lastUse = time.Now()
		m.owner = client
		e.mu.Unlock()
	}
	if _, err := m.pc.Write(payload); err != nil {
		fmt.Printf("[NAT64] UDP write: %v\n", err)
	}
	return true
}

func (e *Nat64Engine) udpUpstreamLoop(room *Room, key string, m *nat64UDP) {
	defer m.pc.Close()
	buf := make([]byte, 2048)
	for {
		select {
		case <-e.ctxDone:
			return
		case <-m.done:
			return
		default:
		}
		m.pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := m.pc.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			e.mu.Lock()
			delete(e.udp, key)
			e.mu.Unlock()
			return
		}
		uh := make([]byte, 8+n)
		binary.BigEndian.PutUint16(uh[0:2], m.dstPort)
		binary.BigEndian.PutUint16(uh[2:4], m.guestPort)
		binary.BigEndian.PutUint16(uh[4:6], uint16(8+n))
		binary.BigEndian.PutUint16(uh[6:8], 0)
		copy(uh[8:], buf[:n])
		cs := ip6UpperSum(m.dstIP6, m.guestIP, 17, uh)
		if cs == 0 {
			cs = 0xFFFF
		}
		binary.BigEndian.PutUint16(uh[6:8], cs)
		// Snapshot owner under e.mu (same race as the ping loop:
		// handleUDP rewrites m.owner under this lock).
		e.mu.Lock()
		m.lastUse = time.Now()
		owner := m.owner
		e.mu.Unlock()
		// Host datagrams >1452 B data would exceed the 1500 IP MTU
		// translated verbatim (the 2048 B read buffer admits them);
		// sendUDPToGuest fragments them to <=MTU pieces.
		e.sendUDPToGuest(room, owner, m.guestMAC, m.guestIP, m.dstIP6, uh)
	}
}

// ---- TCP ----

func tcpFlags(b byte) (fin, syn, rst, ack bool) {
	return b&0x01 != 0, b&0x02 != 0, b&0x04 != 0, b&0x10 != 0
}

// tcpMSSOption extracts the MSS option from a TCP header (kind 2,
// length 4). Returns ok=false when absent or malformed.
func tcpMSSOption(th []byte) (uint16, bool) {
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
		if kind == 0 { // EOL
			break
		}
		if kind == 1 { // NOP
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

// sendTCPSeg sends one TCP segment toward the guest, segmenting any
// payload that exceeds the IPv6 link MSS (1440) into MTU-sized pieces
// (see nat64TCPMSS). Every TCP frame this engine emits to a guest goes
// through here, so no caller — whatever size its upstream read
// returned — can emit a >MTU frame (the 1520-byte IP / 1534-byte
// Ethernet pattern that wedges smsc95xx guests).
func (e *Nat64Engine) sendTCPSeg(room *Room, owner *Client, guestMAC net.HardwareAddr, src6, dst6 net.IP, sport, dport uint16, seq, ack uint32, flags byte, payload []byte, mss bool) {
	e.sendTCPSegMax(room, owner, guestMAC, src6, dst6, sport, dport, seq, ack, flags, payload, mss, nat64TCPMSS)
}

// sendTCPSegMax is sendTCPSeg with an explicit per-segment payload cap
// (a flow's sendLimit: min(guest-advertised MSS, link MSS)). The cap
// is itself clamped to the link MSS. Segmentation advances the
// sequence number per piece, preserves the ack on every piece, puts
// FIN/RST only on the final piece, SYN only on the first, and the MSS
// option only on the first (SYN/SYN-ACK) piece — whose budget is
// reduced by the 4 option bytes so header+data still fits the MTU.
func (e *Nat64Engine) sendTCPSegMax(room *Room, owner *Client, guestMAC net.HardwareAddr, src6, dst6 net.IP, sport, dport uint16, seq, ack uint32, flags byte, payload []byte, mss bool, maxPayload int) {
	if maxPayload <= 0 || maxPayload > nat64TCPMSS {
		maxPayload = nat64TCPMSS
	}
	if len(payload) == 0 {
		e.sendTCPSegOnce(room, owner, guestMAC, src6, dst6, sport, dport, seq, ack, flags, payload, mss)
		return
	}
	for off := 0; off < len(payload); {
		capNow := maxPayload
		segMSS := false
		if off == 0 && mss {
			segMSS = true
			if optCap := nat64LinkMTU - nat64IPv6HeaderLen - nat64TCPOptionHdrLen; optCap < capNow {
				capNow = optCap
			}
		}
		if capNow < 1 {
			capNow = 1
		}
		n := capNow
		if rem := len(payload) - off; rem < n {
			n = rem
		}
		chunkFlags := flags
		if off+n < len(payload) {
			chunkFlags &^= 0x01 | 0x04 // FIN/RST ride only the final piece
		}
		if off > 0 {
			chunkFlags &^= 0x02 // SYN rides only the first piece
		}
		e.sendTCPSegOnce(room, owner, guestMAC, src6, dst6, sport, dport, seq+uint32(off), ack, chunkFlags, payload[off:off+n], segMSS)
		off += n
	}
}

func (e *Nat64Engine) sendTCPSegOnce(room *Room, owner *Client, guestMAC net.HardwareAddr, src6, dst6 net.IP, sport, dport uint16, seq, ack uint32, flags byte, payload []byte, mss bool) {
	th := make([]byte, 20+len(payload))
	if mss {
		th = make([]byte, 24+len(payload))
		th[20], th[21] = 2, 4
		binary.BigEndian.PutUint16(th[22:24], nat64TCPMSS) // MSS 1440
	}
	binary.BigEndian.PutUint16(th[0:2], sport)
	binary.BigEndian.PutUint16(th[2:4], dport)
	binary.BigEndian.PutUint32(th[4:8], seq)
	binary.BigEndian.PutUint32(th[8:12], ack)
	th[12] = byte((len(th) - len(payload)) / 4 << 4)
	th[13] = flags
	binary.BigEndian.PutUint16(th[14:16], 65535)
	binary.BigEndian.PutUint16(th[16:18], 0)
	copy(th[len(th)-len(payload):], payload)
	cs := ip6UpperSum(src6, dst6, 6, th)
	if cs == 0 {
		cs = 0xFFFF
	}
	binary.BigEndian.PutUint16(th[16:18], cs)
	frame := buildIP6Reply(guestMAC, dst6, src6, 6, 64, th)
	sendToOwner(room, owner, frame)
}

func (e *Nat64Engine) sendRST(room *Room, owner *Client, guestMAC net.HardwareAddr, src6, dst6 net.IP, sport, dport uint16, seq uint32) {
	e.sendTCPSeg(room, owner, guestMAC, dst6, src6, dport, sport, 0, seq, 0x14, nil, false)
}

func (e *Nat64Engine) handleTCP(msg []byte, guestMAC net.HardwareAddr, src6, dst6, dst4 net.IP, th []byte, client *Client, room *Room) bool {
	if len(th) < 20 {
		return true
	}
	sport := binary.BigEndian.Uint16(th[0:2])
	dport := binary.BigEndian.Uint16(th[2:4])
	seq := binary.BigEndian.Uint32(th[4:8])
	// ack := binary.BigEndian.Uint32(th[8:12])
	doff := int(th[12]>>4) * 4
	if doff < 20 || doff > len(th) {
		return true
	}
	fin, syn, rst, _ := tcpFlags(th[13])
	payload := append([]byte{}, th[doff:]...)
	key := tcpKey(src6, sport, dst6, dport)

	e.mu.Lock()
	m, ok := e.tcp[key]
	if !ok {
		if !syn || rst {
			e.mu.Unlock()
			return true // stray non-SYN for unknown flow: drop (guest retransmits)
		}
		// The guest's advertised MSS caps how large a segment we may
		// send back to it; absent one we fall back to the link MSS.
		// (Our SYN-ACK separately advertises the link MSS 1440 for
		// the guest->gateway direction.)
		peerMSS, _ := tcpMSSOption(th)
		m = &nat64TCP{
			guestMAC: append(net.HardwareAddr{}, guestMAC...), guestIP: append(net.IP{}, src6...),
			guestPort: sport, dstIP6: append(net.IP{}, dst6...), dstPort: dport,
			owner: client, state: tcpStateDialing, peerISN: seq, peerMSS: peerMSS,
			rcvNxt: seq + 1, lastUse: time.Now(),
		}
		e.tcp[key] = m
		e.mu.Unlock()
		go e.tcpDial(room, key, m, dst4)
		return true
	}
	// Flow fields are guarded by m.mu (upstream loop, sweeper); take it
	// here in the established e.mu -> m.mu lock order.
	m.mu.Lock()
	m.owner = client
	m.lastUse = time.Now()
	state := m.state
	m.mu.Unlock()
	e.mu.Unlock()

	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case rst:
		m.conn.Close()
		e.dropTCP(key)
		return true
	case syn && state == tcpStateEstab:
		// Duplicate SYN (our SYN-ACK was lost): resend it verbatim.
		e.sendTCPSeg(room, m.owner, m.guestMAC, m.dstIP6, m.guestIP, m.dstPort, m.guestPort, m.iss, m.peerISN+1, 0x12, nil, true)
		return true
	case state != tcpStateEstab && state != tcpStateFinHost:
		// Dialing (SYN retransmits: dial covers the original ISN, the
		// SYN-ACK will match) or guest-FINed (nothing left to consume):
		// drop; retransmit covers.
		return true
	}
	// Established (or host-FINed): accept in-order bytes only.
	if seq != m.rcvNxt {
		if len(payload) == 0 && !fin {
			return true // dup ACK, nothing to do
		}
		// Out-of-order: re-ACK current position so the guest retransmits.
		e.sendTCPSeg(room, m.owner, m.guestMAC, m.dstIP6, m.guestIP, m.dstPort, m.guestPort, m.sndNxt, m.rcvNxt, 0x10, nil, false)
		return true
	}
	if len(payload) > 0 {
		if state == tcpStateFinHost {
			e.sendRST(room, m.owner, m.guestMAC, m.guestIP, m.dstIP6, m.guestPort, m.dstPort, m.rcvNxt)
			return true
		}
		if _, err := m.conn.Write(payload); err != nil {
			e.sendRST(room, m.owner, m.guestMAC, m.guestIP, m.dstIP6, m.guestPort, m.dstPort, m.rcvNxt)
			m.conn.Close()
			e.dropTCP(key)
			return true
		}
		m.rcvNxt += uint32(len(payload))
	}
	if fin {
		m.rcvNxt++
		m.conn.CloseWrite()
		if m.state == tcpStateFinHost {
			m.conn.Close()
			e.dropTCP(key)
			return true
		}
		m.state = tcpStateFinGuest
	}
	// ACK everything consumed so far.
	e.sendTCPSeg(room, m.owner, m.guestMAC, m.dstIP6, m.guestIP, m.dstPort, m.guestPort, m.sndNxt, m.rcvNxt, 0x10, nil, false)
	return true
}

func (e *Nat64Engine) dropTCP(key string) {
	if m, ok := e.tcp[key]; ok {
		_ = m
		delete(e.tcp, key)
	}
}

func (e *Nat64Engine) tcpDial(room *Room, key string, m *nat64TCP, dst4 net.IP) {
	d := net.Dialer{Timeout: 10 * time.Second}
	c, err := d.Dial("tcp4", net.JoinHostPort(dst4.String(), fmt.Sprintf("%d", m.dstPort)))
	var conn *net.TCPConn
	if err == nil {
		var ok bool
		if conn, ok = c.(*net.TCPConn); !ok {
			c.Close()
			err = fmt.Errorf("not TCP")
		} else {
			_ = conn.SetNoDelay(true)
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	cur, ok := e.tcp[key]
	if !ok || cur != m {
		if err == nil {
			conn.Close()
		}
		return // superseded / gone
	}
	if err != nil {
		fmt.Printf("[NAT64] TCP dial %v:%d: %v\n", dst4, m.dstPort, err)
		m.mu.Lock()
		isn := m.peerISN
		m.mu.Unlock()
		e.sendRST(room, m.owner, m.guestMAC, m.guestIP, m.dstIP6, m.guestPort, m.dstPort, isn+1)
		delete(e.tcp, key)
		return
	}
	m.mu.Lock()
	m.conn = conn
	// Simple time-based ISS; enough for a test gateway.
	m.iss = uint32(time.Now().UnixNano() & 0xFFFFFFFF)
	m.sndNxt = m.iss + 1
	m.state = tcpStateEstab
	m.lastUse = time.Now()
	iss, ack := m.iss, m.peerISN+1
	m.mu.Unlock()
	e.sendTCPSeg(room, m.owner, m.guestMAC, m.dstIP6, m.guestIP, m.dstPort, m.guestPort, iss, ack, 0x12, nil, true)
	go e.tcpUpstreamLoop(room, key, m)
}

func (e *Nat64Engine) tcpUpstreamLoop(room *Room, key string, m *nat64TCP) {
	defer m.conn.Close()
	// Read at most the IPv6 link MSS: the v4 peer may use MSS 1460
	// (IP total 1500), which translated verbatim becomes a 1520-byte
	// IPv6 packet (1534-byte Ethernet) — over the advertised 1500
	// MTU and fatal to smsc95xx guests. sendTCPSegMax re-segments to
	// the flow's sendLimit as a second line of defence.
	buf := make([]byte, nat64TCPMSS)
	for {
		select {
		case <-e.ctxDone:
			return
		default:
		}
		m.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := m.conn.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			// Host EOF/error: FIN the guest (once), then drop.
			m.mu.Lock()
			if m.state == tcpStateEstab || m.state == tcpStateFinGuest {
				e.sendTCPSeg(room, m.owner, m.guestMAC, m.dstIP6, m.guestIP, m.dstPort, m.guestPort, m.sndNxt, m.rcvNxt, 0x11, nil, false)
				m.sndNxt++
				if m.state == tcpStateFinGuest {
					m.mu.Unlock()
					e.mu.Lock()
					e.dropTCP(key)
					e.mu.Unlock()
					return
				}
				m.state = tcpStateFinHost
			}
			m.mu.Unlock()
			if m.state == tcpStateFinHost {
				// Wait a grace period for the guest FIN, then give up.
				select {
				case <-e.ctxDone:
				case <-time.After(30 * time.Second):
				}
			}
			e.mu.Lock()
			e.dropTCP(key)
			e.mu.Unlock()
			return
		}
		m.mu.Lock()
		pl := append([]byte{}, buf[:n]...)
		e.sendTCPSegMax(room, m.owner, m.guestMAC, m.dstIP6, m.guestIP, m.dstPort, m.guestPort, m.sndNxt, m.rcvNxt, 0x18, pl, false, m.sendLimit())
		m.sndNxt += uint32(n)
		m.lastUse = time.Now()
		m.mu.Unlock()
	}
}

// ---- sweeper ----

func (e *Nat64Engine) sweepLoop() {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-e.ctxDone:
			return
		case <-t.C:
			now := time.Now()
			e.mu.Lock()
			for k, m := range e.udp {
				if now.Sub(m.lastUse) > 90*time.Second {
					close(m.done)
					m.pc.Close()
					delete(e.udp, k)
				}
			}
			for k, m := range e.tcp {
				m.mu.Lock()
				idle := now.Sub(m.lastUse)
				m.mu.Unlock()
				if idle > 600*time.Second {
					m.conn.Close()
					delete(e.tcp, k)
				}
			}
			for k, m := range e.ping {
				if now.Sub(m.lastUse) > 90*time.Second {
					close(m.done)
					m.pc.Close()
					delete(e.ping, k)
				}
			}
			e.mu.Unlock()
		}
	}
}

// ---- DNS64 ----

var dnsUpstreamOnce = struct {
	sync.Once
	servers []string
}{}

func dnsUpstream() []string {
	dnsUpstreamOnce.Do(func() {
		if cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf"); err == nil && len(cfg.Servers) > 0 {
			dnsUpstreamOnce.servers = append([]string{}, cfg.Servers...)
		} else {
			dnsUpstreamOnce.servers = []string{"8.8.8.8:53", "1.1.1.1:53"}
		}
	})
	return dnsUpstreamOnce.servers
}

func dnsExchange(query []byte, qtype uint16) (*dns.Msg, error) {
	req := new(dns.Msg)
	if err := req.Unpack(query); err != nil {
		return nil, err
	}
	servers := dnsUpstream()
	if testDNSServer != "" {
		servers = []string{testDNSServer}
	}
	c := new(dns.Client)
	c.Timeout = 4 * time.Second
	var last error
	for _, s := range servers {
		req.Id = dns.Id()
		req.Question[0].Qtype = qtype
		resp, _, err := c.Exchange(req, dnsServerAddr(s))
		if err == nil && resp != nil {
			return resp, nil
		}
		last = err
	}
	return nil, last
}

// testDNSServer overrides upstream resolution in unit tests.
var testDNSServer = ""

// dnsServerAddr normalizes a resolver address from /etc/resolv.conf
// (bare IP, no port) to host:port, which miekg's Exchange requires —
// without this, DNS64 fails instantly against a bare-IP stub resolver
// ("missing port in address") while ported test servers mask it.
func dnsServerAddr(s string) string {
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	return net.JoinHostPort(s, "53")
}

func (e *Nat64Engine) handleDNS64(msg []byte, guestMAC net.HardwareAddr, src6 net.IP, th []byte, client *Client, room *Room) bool {
	if len(th) < 8 {
		return true
	}
	sport := binary.BigEndian.Uint16(th[0:2])
	query := append([]byte{}, th[8:]...)
	req := new(dns.Msg)
	if req.Unpack(query) != nil || len(req.Question) == 0 {
		return true
	}
	q := req.Question[0]
	var out *dns.Msg
	switch q.Qtype {
	case dns.TypeAAAA:
		resp, err := dnsExchange(query, dns.TypeAAAA)
		if err == nil && resp != nil && resp.Rcode == dns.RcodeSuccess && hasRRType(resp, dns.TypeAAAA) {
			out = resp
			break
		}
		arec, err := dnsExchange(query, dns.TypeA)
		if err != nil || arec == nil {
			return true
		}
		if arec.Rcode != dns.RcodeSuccess || !hasRRType(arec, dns.TypeA) {
			out = arec // NODATA/NXDOMAIN passthrough
			break
		}
		out = new(dns.Msg)
		out.SetReply(req)
		for _, rr := range arec.Answer {
			if a, ok := rr.(*dns.A); ok {
				ttl := a.Hdr.Ttl
				if ttl > dns64TTLMax {
					ttl = dns64TTLMax
				}
				out.Answer = append(out.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: a.Hdr.Name, Rrtype: dns.TypeAAAA, Class: a.Hdr.Class, Ttl: ttl},
					AAAA: append(append(net.IP{}, nat64Prefix[:12]...), 0, 0, 0, 0),
				})
				copy(out.Answer[len(out.Answer)-1].(*dns.AAAA).AAAA[12:], a.A.To4())
			}
		}
	case dns.TypeA:
		resp, err := dnsExchange(query, dns.TypeA)
		if err != nil || resp == nil {
			return true
		}
		out = resp
	default:
		resp, err := dnsExchange(query, q.Qtype)
		if err != nil || resp == nil {
			return true
		}
		out = resp
	}
	if out == nil {
		return true
	}
	// Restore the GUEST's transaction ID on every path: dnsExchange
	// randomizes the ID for the upstream exchange, and passthrough
	// answers (real AAAA, plain A, other types) would otherwise carry
	// the upstream ID — real stub resolvers/guests drop mismatched IDs
	// as unauthenticated, which looked like a silent DNS64 timeout.
	out.Id = req.Id
	packed, err := out.Pack()
	if err != nil {
		return true
	}
	uh := make([]byte, 8+len(packed))
	binary.BigEndian.PutUint16(uh[0:2], 53)
	binary.BigEndian.PutUint16(uh[2:4], sport)
	binary.BigEndian.PutUint16(uh[4:6], uint16(8+len(packed)))
	binary.BigEndian.PutUint16(uh[6:8], 0)
	copy(uh[8:], packed)
	srcULA := roomV6ULA(room)
	cs := ip6UpperSum(srcULA, src6, 17, uh)
	if cs == 0 {
		cs = 0xFFFF
	}
	binary.BigEndian.PutUint16(uh[6:8], cs)
	// A synthesized/passthrough answer can pack past the link MTU;
	// sendUDPToGuest fragments it (see there for why fragmentation,
	// not DNS TC truncation, is this gateway's policy).
	e.sendUDPToGuest(room, client, guestMAC, src6, srcULA, uh)
	fmt.Printf("[DNS64] %s %s -> %d answer(s)\n", q.Name, dns.TypeToString[q.Qtype], len(out.Answer))
	return true
}

func hasRRType(m *dns.Msg, t uint16) bool {
	for _, rr := range m.Answer {
		if rr.Header().Rrtype == t {
			return true
		}
	}
	return false
}
