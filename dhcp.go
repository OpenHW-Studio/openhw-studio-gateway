package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/gorilla/websocket"
	"github.com/insomniacslk/dhcp/dhcpv4"
)

var (
	globalNextIP   byte = 2
	globalMacToIP       = make(map[string]net.IP)
	globalIPToPort      = make(map[string]int)
	// Live TCP forward listeners by board IP, so releaseLeasesForClient
	// can close them when a lease is released instead of leaking one
	// listener goroutine (and its port) per released address forever.
	globalIPListeners = make(map[string]net.Listener)
	dhcpMutex         sync.Mutex
)

// ---- UDP forward (host -> board) --------------------------------------
// The gVisor virtualnetwork.Dial API only supports TCP, so UDP server
// roles on the board (e.g. CoAP on 5683) are forwarded manually:
//   - inbound: 127.0.0.1:<uport>/udp -> injected into the VN as
//     192.168.4.1:<alloc> -> board:5683 (raw eth frame on the room pipe)
//   - replies: board -> 192.168.4.1:<alloc> are snooped in handleClient
//     (before they reach the VN pipe) and relayed to the host client.
//
// This keeps everything inside addresses the board can route (no hairpin
// through the host stack, which gVisor NAT cannot return).
type udpFwdEntry struct {
	uconn      *net.UDPConn
	clientAddr *net.UDPAddr
	last       time.Time
}

var (
	udpFwdMu        sync.Mutex
	udpFwdBySport              = make(map[uint16]*udpFwdEntry)
	udpFwdNextSport uint16     = 40000
	vnPipeMu        sync.Mutex // serializes length-prefixed writes to room pipes
)

// One UDP listener per (forwarding scope, board IP), created on first
// DHCP in that scope. The room binding is refreshed on EVERY DHCP: rooms
// are per-connection, so a listener that keeps injecting into a dead
// room's pipe would blackhole everything.
// uport is the host-side listen port for THIS board (allocated per-scope/
// per-IP like the TCP forward above, NOT a fixed 5683: a second board's
// bind would otherwise fail and steal the first board's forward).
// Reported to the host via the UDP_FORWARD message so tests send to the
// right port.
//
// Scoping (round-8 fix for the worker-O live-cell finding): the key is
// NOT the bare IP string. In a mixed gateway a shared-pool guest and an
// isolated sbc- room can both hold 192.168.4.2 (each pool counts from
// .2), and each isolated room has its OWN VN/pipe — keying by IP alone
// let the isolated room's DHCP refresh overwrite the shared listener's
// room binding, so host frames for the shared guest were injected into
// the isolated room. The scope is therefore the room's SessionId for
// room-pool rooms (public mode / isolated sbc- rooms, matching the DHCP
// lease branch in handleDHCP) and "" (one shared namespace) for
// shared-pool rooms, which preserves the historical non-room behaviour:
// one listener per IP across all shared rooms, refreshed to the room
// that most recently leased the IP. The UDP proxy loop is bound to its
// listener by key at creation, so a refresh can never retarget another
// scope's socket.
type udpFwdListener struct {
	uconn    *net.UDPConn
	uport    int
	room     *Room
	mac      string
	key      string
	targetIP string
	scope    string
}

var udpFwdListeners = make(map[string]*udpFwdListener)

// udpFwdScope is the forwarding-scope component of a listener key:
// SessionId for room-pool rooms (own VN, own listener lifecycle), ""
// for the shared pool.
func udpFwdScope(room *Room) string {
	if room != nil && (isPublicMode() || room.Isolated) {
		if room.SessionId != "" {
			return room.SessionId
		}
		return fmt.Sprintf("room-%p", room)
	}
	return ""
}

func udpFwdSharedKey(ipStr string) string { return "|" + ipStr }

func udpFwdKey(room *Room, ipStr string) string {
	return udpFwdScope(room) + "|" + ipStr
}

func refreshUDPFwdRoom(ipStr string, room *Room, mac string) {
	udpFwdMu.Lock()
	defer udpFwdMu.Unlock()
	if l, ok := udpFwdListeners[udpFwdKey(room, ipStr)]; ok {
		l.room = room
		l.mac = mac
	}
}

// ensureUDPFwdListener is the lookup-or-create for a (scope, IP) UDP
// forward: an existing listener's room binding is refreshed to the
// leasing room; otherwise a new socket is bound (probing upward from
// 5683 so scopes never share a port) and its proxy loop started. Returns
// the host listen port, or 0 if no port could be bound.
func ensureUDPFwdListener(room *Room, ipStr, mac string) int {
	key := udpFwdKey(room, ipStr)
	udpFwdMu.Lock()
	defer udpFwdMu.Unlock()
	if l, ok := udpFwdListeners[key]; ok {
		l.room = room
		l.mac = mac
		return l.uport
	}
	uport := 5683
	for {
		uaddr, uerr := net.ResolveUDPAddr("udp", fmt.Sprintf("127.0.0.1:%d", uport))
		if uerr != nil {
			return 0
		}
		uconn, uerr := net.ListenUDP("udp", uaddr)
		if uerr == nil {
			udpFwdListeners[key] = &udpFwdListener{uconn: uconn, uport: uport, room: room, mac: mac, key: key, targetIP: ipStr, scope: udpFwdScope(room)}
			go handleUDPProxy(uconn, key)
			scope := udpFwdScope(room)
			if scope == "" {
				scope = "shared"
			}
			fmt.Printf("[Port Forward] Mapped 127.0.0.1:%d/udp -> %s:5683 (scope %s)\n", uport, ipStr, scope)
			return uport
		}
		uport++
	}
}

// closeUDPFwdListenersForRoom closes every forward listener scoped to a
// room-pool room (its own VN died with the room). Shared-scope listeners
// are never touched: other shared rooms may still hold those leases.
func closeUDPFwdListenersForRoom(room *Room) int {
	scope := udpFwdScope(room)
	if scope == "" {
		return 0
	}
	udpFwdMu.Lock()
	var dead []*net.UDPConn
	for k, l := range udpFwdListeners {
		if l.scope == scope {
			dead = append(dead, l.uconn)
			delete(udpFwdListeners, k)
		}
	}
	udpFwdMu.Unlock()
	for _, uc := range dead {
		uc.Close()
	}
	if len(dead) > 0 {
		fmt.Printf("[Port Forward] Closed %d UDP forward listener(s) for emptied room %s\n", len(dead), room.SessionId)
	}
	return len(dead)
}

func udpFwdLookup(sport uint16) *udpFwdEntry {
	udpFwdMu.Lock()
	defer udpFwdMu.Unlock()
	return udpFwdBySport[sport]
}

// handleDHCP processes DHCP Discover/Request packets, assigns an IP, and sends an Offer/ACK directly back to the client.
// Per-client DHCP rate limit: a legit guest DHCP client retries a
// handful of times (udhcpc/NeworkManager), while a hostile or wedged
// client can burn pool addresses by churning source MACs (each new MAC
// takes a pool slot; release-on-disconnect does not help while the
// connection stays open). Fixed window: 20 lease attempts per 10 s per
// WebSocket client. Excess DISCOVER/REQUESTs are dropped silently
// (no lease, no reply) and logged once per window.
const (
	dhcpRateWindow = 10 * time.Second
	dhcpRateMax    = 20
)

func clientDHCPAllowed(c *Client) bool {
	if c == nil {
		return true
	}
	now := time.Now()
	c.dhcpMu.Lock()
	defer c.dhcpMu.Unlock()
	if now.Sub(c.dhcpWinStart) >= dhcpRateWindow || c.dhcpWinStart.IsZero() {
		c.dhcpWinStart = now
		c.dhcpCount = 0
	}
	c.dhcpCount++
	if c.dhcpCount == dhcpRateMax+1 {
		fmt.Printf("[DHCP] Rate limit: dropping further lease attempts from one client (>%d/%s)\n", dhcpRateMax, dhcpRateWindow)
	}
	return c.dhcpCount <= dhcpRateMax
}

func handleDHCP(msg []byte, packet gopacket.Packet, client *Client, room *Room) {
	if !clientDHCPAllowed(client) {
		return
	}
	fmt.Println("\n[DHCP] --- Intercepted UDP Port 67 Packet! ---")
	ethLayer := packet.Layer(layers.LayerTypeEthernet)
	if ethLayer == nil {
		fmt.Println("[DHCP] Error: No Ethernet Layer found.")
		return
	}
	eth, _ := ethLayer.(*layers.Ethernet)

	udpLayer := packet.Layer(layers.LayerTypeUDP)
	if udpLayer == nil {
		fmt.Println("[DHCP] Error: No UDP Layer found.")
		return
	}
	udp, _ := udpLayer.(*layers.UDP)

	dhcpPacket, err := dhcpv4.FromBytes(udp.Payload)
	if err != nil {
		fmt.Printf("[DHCP] Error parsing DHCP: %v\n", err)
		return
	}

	macString := eth.SrcMAC.String()

	gatewayMode := os.Getenv("GATEWAY_MODE")
	var assignedIP net.IP

	if gatewayMode == "public" || (room != nil && room.Isolated) {
		room.Lock()
		ip, exists := room.MacToIP[macString]
		if !exists {
			ip = net.IPv4(192, 168, 4, room.NextIP)
			room.NextIP++
			if room.NextIP > 250 {
				room.NextIP = 2
			}
			room.MacToIP[macString] = ip
		}
		assignedIP = ip
		room.Unlock()

		client.WriteMutex.Lock()
		client.Conn.WriteMessage(websocket.TextMessage, []byte("BOARD_IP:"+assignedIP.String()))
		client.WriteMutex.Unlock()

		// Isolated rooms (local mode) get their OWN UDP forward listener,
		// scoped to this room (see udpFwdScope): the shared-pool listener
		// for the same IP string belongs to a different VN and must never
		// be retargeted at this room (round-7 live-cell bug). TCP forward
		// stays shared-only: handleProxy dials the GLOBAL VN, which is
		// not this room's VN, so a per-room TCP forward would need a
		// room-scoped dial path this tree does not have. Public mode
		// keeps its historical "no forwards" meaning.
		if !isPublicMode() {
			if uport := ensureUDPFwdListener(room, assignedIP.String(), macString); uport > 0 {
				client.WriteMutex.Lock()
				client.Conn.WriteMessage(websocket.TextMessage, []byte(fmt.Sprintf("UDP_FORWARD:127.0.0.1:%d", uport)))
				client.WriteMutex.Unlock()
			}
		}
	} else {
		dhcpMutex.Lock()
		ip, exists := globalMacToIP[macString]
		if !exists {
			ip = net.IPv4(192, 168, 4, globalNextIP)
			globalNextIP++
			if globalNextIP > 250 {
				globalNextIP = 2
			}
			globalMacToIP[macString] = ip
		}
		assignedIP = ip

		ipStr := assignedIP.String()
		port, hasProxy := globalIPToPort[ipStr]
		if !hasProxy {
			port = 8080
			for {
				ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
				if err == nil {
					globalIPToPort[ipStr] = port
					globalIPListeners[ipStr] = ln
					go func(listener net.Listener, targetIP string, assignedPort int) {
						defer listener.Close()
						for {
							conn, err := listener.Accept()
							if err != nil {
								return
							}
							go handleProxy(conn, targetIP)
						}
					}(ln, ipStr, port)

					fmt.Printf("[Port Forward] Mapped 127.0.0.1:%d -> %s:80\n", port, ipStr)
					break
				}
				port++
			}
		}

		// Always ensure UDP forward exists and send BOARD_IP / PORT_FORWARD /
		// UDP_FORWARD on every DHCP lease (not only the first time), so a
		// reconnected WS or renewed lease always restores the UI link.
		uport := ensureUDPFwdListener(room, ipStr, macString)
		client.WriteMutex.Lock()
		client.Conn.WriteMessage(websocket.TextMessage, []byte("BOARD_IP:"+ipStr))
		client.Conn.WriteMessage(websocket.TextMessage, []byte(fmt.Sprintf("PORT_FORWARD:http://127.0.0.1:%d", port)))
		if uport > 0 {
			client.Conn.WriteMessage(websocket.TextMessage, []byte(fmt.Sprintf("UDP_FORWARD:127.0.0.1:%d", uport)))
		}
		client.WriteMutex.Unlock()
		dhcpMutex.Unlock()
	}

	// Refresh THIS scope's UDP-forward room binding on EVERY DHCP: rooms
	// are per-connection, so injecting into a dead room's pipe would
	// blackhole all forwarded datagrams for the rest of the gateway's
	// life. Scope-keyed (udpFwdKey): an isolated room's lease refreshes
	// only its own listener and can no longer steal the shared one.
	refreshUDPFwdRoom(assignedIP.String(), room, macString)

	var replyDHCP *dhcpv4.DHCPv4
	serverIP := net.IPv4(192, 168, 4, 1)
	routerIP := net.IPv4(192, 168, 4, 1)
	// DNS servers advertised in the lease.
	//
	// PRIMARY: the gateway's OWN resolver (192.168.4.1:53) — the gVisor VN
	// runs a DNS server bound to the gateway IP (gvisor-tap-vsock
	// pkg/virtualnetwork/services.go: dnsServer() binds GatewayIP:53) and
	// it resolves through the HOST resolver. That is the only resolver that
	// lives in the guest's own L2 domain, so it always answers.
	//
	// SECONDARY: 8.8.8.8 — kept as a fallback for guests that need the
	// public resolver (the VN reaches it through the gVisor UDP forwarder,
	// which dials the public resolver from the host). Advertised second so
	// a guest never has to leave the VN for a name lookup.
	//
	// Before this change the lease advertised 8.8.8.8 ONLY, so a guest
	// that took its resolver from DHCP depended on the host's direct
	// internet path; a guest with a static IP had no resolver at all.
	dnsServers := []net.IP{serverIP, net.IPv4(8, 8, 8, 8)}
	netmask := net.IPv4Mask(255, 255, 255, 0)

	msgType := dhcpPacket.MessageType()
	if msgType == dhcpv4.MessageTypeDiscover {
		fmt.Printf("[DHCP] Intercepted DISCOVER from %s. Offering %s (dns %v)\n", macString, assignedIP, dnsServers)
		replyDHCP, _ = dhcpv4.NewReplyFromRequest(dhcpPacket,
			dhcpv4.WithMessageType(dhcpv4.MessageTypeOffer),
			dhcpv4.WithYourIP(assignedIP),
			dhcpv4.WithServerIP(serverIP),
			dhcpv4.WithOption(dhcpv4.OptServerIdentifier(serverIP)),
			dhcpv4.WithRouter(routerIP),
			dhcpv4.WithDNS(dnsServers...),
			dhcpv4.WithNetmask(netmask),
			dhcpv4.WithLeaseTime(86400),
		)
	} else if msgType == dhcpv4.MessageTypeRequest {
		fmt.Printf("[DHCP] Intercepted REQUEST from %s. Acknowledging %s (dns %v)\n", macString, assignedIP, dnsServers)
		replyDHCP, _ = dhcpv4.NewReplyFromRequest(dhcpPacket,
			dhcpv4.WithMessageType(dhcpv4.MessageTypeAck),
			dhcpv4.WithYourIP(assignedIP),
			dhcpv4.WithServerIP(serverIP),
			dhcpv4.WithOption(dhcpv4.OptServerIdentifier(serverIP)),
			dhcpv4.WithRouter(routerIP),
			dhcpv4.WithDNS(dnsServers...),
			dhcpv4.WithNetmask(netmask),
			dhcpv4.WithLeaseTime(86400),
		)
	} else {
		return
	}

	ethReply := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x5a, 0x94, 0xef, 0xe4, 0x0c, 0xdd},
		DstMAC:       net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, // Broadcast MAC for DHCP Reply
		EthernetType: layers.EthernetTypeIPv4,
	}
	ipv4Reply := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolUDP,
		SrcIP:    serverIP,
		DstIP:    net.IPv4(255, 255, 255, 255), // Broadcast IP
	}
	udpReply := &layers.UDP{
		SrcPort: 67,
		DstPort: 68,
	}
	udpReply.SetNetworkLayerForChecksum(ipv4Reply)

	buffer := gopacket.NewSerializeBuffer()
	options := gopacket.SerializeOptions{
		ComputeChecksums: true,
		FixLengths:       true,
	}
	gopacket.SerializeLayers(buffer, options,
		ethReply,
		ipv4Reply,
		udpReply,
		gopacket.Payload(replyDHCP.ToBytes()),
	)

	replyMsg := buffer.Bytes()

	fmt.Printf("[DHCP] Sending %d byte reply back to client MAC: %s\n", len(replyMsg), eth.SrcMAC.String())

	client.WriteMutex.Lock()
	client.Conn.WriteMessage(websocket.BinaryMessage, replyMsg)
	client.WriteMutex.Unlock()
}

// udpFwdReadBufSize is the host-socket read buffer for the UDP forward.
// It covers the largest datagram IPv4 UDP can express (payload 65507 B
// behind the 16-bit length field), so ReadFromUDP can NEVER truncate a
// valid host datagram. (Pre-round-7 this was 2048 B: anything larger was
// silently truncated at the socket read AND built into a single >MTU
// frame — both hazards are gone: oversized datagrams are fragmented at
// the IPv4 layer in injectToVN, sized to what the socket delivered.)
const udpFwdReadBufSize = 65535

// UDP port forward 127.0.0.1:<listen port> -> board:5683 (CoAP and other
// UDP server roles on the board). The VN Dial API is TCP-only, so frames
// are injected raw: 192.168.4.1:<alloc> -> board:5683 straight onto the
// room pipe. Board replies to 192.168.4.1:<alloc> are snooped in
// handleClient (main.go) and relayed to the host client — never entering
// gVisor, which has no listener for them.
func handleUDPProxy(uconn *net.UDPConn, key string) {
	defer uconn.Close()
	buf := make([]byte, udpFwdReadBufSize)
	for {
		uconn.SetReadDeadline(time.Now().Add(60 * time.Second))
		n, addr, err := uconn.ReadFromUDP(buf)
		if err != nil {
			// Deadline expiry just re-arms the loop; any other error
			// (e.g. the listener was closed on lease release) must exit
			// — continuing would busy-spin on a dead socket forever.
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		udpFwdMu.Lock()
		// Bound to THIS listener by its (scope, IP) key at creation: a
		// refresh in another scope (same IP string, different room/VN)
		// can never retarget this socket, and a deleted/replaced entry
		// (lease released under us) drops instead of misinjecting.
		l, ok := udpFwdListeners[key]
		if !ok || l.uconn != uconn || l.room == nil {
			udpFwdMu.Unlock()
			continue
		}
		room, mac, targetIP := l.room, l.mac, l.targetIP
		udpFwdNextSport++
		if udpFwdNextSport < 40000 {
			udpFwdNextSport = 40000
		}
		sport := udpFwdNextSport
		udpFwdBySport[sport] = &udpFwdEntry{uconn: uconn, clientAddr: addr, last: time.Now()}
		udpFwdMu.Unlock()
		if derr := injectToVN(room, mac, targetIP, sport, buf[:n]); derr != nil {
			udpFwdMu.Lock()
			delete(udpFwdBySport, sport)
			udpFwdMu.Unlock()
		}
	}
}

// divertUDPForward relays board -> 192.168.4.1:<alloc> replies to the
// mapped host client. Returns true when the frame was consumed (caller
// must skip the VN pipe AND the room broadcast for it).
// sendARPReply answers an ARP request for the gateway IP (192.168.4.1)
// directly on the requesting client (see main.go hub loop). gVisor answers
// ARPs itself, but its cold stack can take ~1s for the first one — long
// enough for the board to give up on its first reply of a session.
func sendARPReply(client *Client, req *layers.ARP) {
	ethReply := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x5a, 0x94, 0xef, 0xe4, 0x0c, 0xdd},
		DstMAC:       req.SourceHwAddress,
		EthernetType: layers.EthernetTypeARP,
	}
	arpReply := &layers.ARP{
		AddrType:          req.AddrType,
		Protocol:          req.Protocol,
		HwAddressSize:     req.HwAddressSize,
		ProtAddressSize:   req.ProtAddressSize,
		Operation:         layers.ARPReply,
		SourceHwAddress:   []byte{0x5a, 0x94, 0xef, 0xe4, 0x0c, 0xdd},
		SourceProtAddress: req.DstProtAddress,
		DstHwAddress:      req.SourceHwAddress,
		DstProtAddress:    req.SourceProtAddress,
	}
	buffer := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}
	if serr := gopacket.SerializeLayers(buffer, opts, ethReply, arpReply); serr != nil {
		return
	}
	client.WriteMutex.Lock()
	client.Conn.WriteMessage(websocket.BinaryMessage, buffer.Bytes())
	client.WriteMutex.Unlock()
}

func divertUDPForward(packet gopacket.Packet, room *Room) bool {
	_ = room
	ipLayer := packet.Layer(layers.LayerTypeIPv4)
	udpLayer := packet.Layer(layers.LayerTypeUDP)
	if ipLayer == nil || udpLayer == nil {
		return false
	}
	ip, _ := ipLayer.(*layers.IPv4)
	udp, _ := udpLayer.(*layers.UDP)
	if !ip.DstIP.Equal(net.IPv4(192, 168, 4, 1)) {
		return false
	}
	entry := udpFwdLookup(uint16(udp.DstPort))
	if entry == nil {
		return false
	}
	entry.last = time.Now()
	entry.uconn.WriteToUDP(udp.Payload, entry.clientAddr)
	fmt.Printf("[Port Forward] UDP relay %d bytes -> host client for sport %d\n", len(udp.Payload), uint16(udp.DstPort))
	return true
}

// IPv4 emit bounds for the UDP forward. The link MTU is the same
// 1500 bytes advertised everywhere else (RA MTU option, VN createConfig,
// nat64LinkMTU in nat64.go). A datagram that fits unfragmented carries
// 1472 payload bytes (1500 - 20 IPv4 - 8 UDP); larger ones are sent as
// IPv4 fragments of at most 1480 IP-payload bytes (a multiple of 8, as
// fragment offsets require), so every frame on the pipe is <=1514 bytes.
const (
	udpFwdIPv4HeaderLen = 20
	udpFwdUDPHeaderLen  = 8
	udpFwdFragChunk     = nat64LinkMTU - udpFwdIPv4HeaderLen // 1480
	// udpFwdMaxPayload is the largest payload the 16-bit UDP length
	// field can express over IPv4 (65535 - 20 - 8). handleUDPProxy's
	// read buffer already bounds socket datagrams to this; the check in
	// injectToVN keeps direct callers honest too.
	udpFwdMaxPayload = 65535 - udpFwdIPv4HeaderLen - udpFwdUDPHeaderLen
)

// udpFwdFragID is the IPv4 Identification counter for fragmented
// forwards (atomic). Unfragmented datagrams carry the next value too —
// harmless, and it keeps one code path.
var udpFwdFragID uint32

// ipv4Sum is the ones-complement checksum over the IPv4 pseudo-header
// (src, dst, zero, protocol, upper length) plus data.
func ipv4Sum(src, dst net.IP, proto byte, data []byte) uint16 {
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
	sum += uint32(proto)
	sum += uint32(len(data))
	add(data)
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return uint16(^sum)
}

// buildUDPForwardFrames crafts 192.168.4.1:<sport> -> <targetIP>:5683
// Ethernet/IPv4/UDP frames for payload, fragmented at the IPv4 layer
// when the datagram exceeds the link MTU.
//
// Policy — fragment at IPv4 level, mirroring round 6's NAT64 UDP choice
// (sendUDPToGuest in nat64.go): the host peer is under no MTU constraint
// and its replies can legitimately exceed 1500 bytes, while the frame
// leaving this gateway must not. Before round 7 the whole datagram went
// out as one frame (up to ~2090 B from the old 2048-byte read buffer,
// more with the enlarged one) — the smsc95xx batch-drop class: Linux
// smsc95xx_rx_fixup discards any RX frame over ETH_FRAME_LEN+12 and the
// rest of its turbo URB batch, wedging Pi 3B-class guests. Fragmentation
// delivers the datagram intact (the pipe forwards raw frames to the guest
// NIC and the guest IP stack reassembles; every fragment is <=1514 B),
// where a drop would silently lose CoAP-style requests larger than the
// MTU and leave the host peer to time out. The UDP checksum is computed
// once over the WHOLE datagram before fragmentation, so it stays valid
// over the reassembled payload; each fragment carries its own IPv4
// header checksum. No frame built here can exceed 1514 bytes.
func buildUDPForwardFrames(dstMAC net.HardwareAddr, targetIP net.IP, sport uint16, payload []byte, fragID uint16) [][]byte {
	srcIP := net.IPv4(192, 168, 4, 1)
	dstIP := targetIP.To4()
	// One whole UDP datagram first (header checksum over everything).
	dgram := make([]byte, udpFwdUDPHeaderLen+len(payload))
	binary.BigEndian.PutUint16(dgram[0:2], sport)
	binary.BigEndian.PutUint16(dgram[2:4], 5683)
	binary.BigEndian.PutUint16(dgram[4:6], uint16(len(dgram)))
	copy(dgram[8:], payload)
	// Checksum over the WHOLE datagram (field still zero), before
	// fragmentation splits it — it stays valid over the reassembled
	// payload the guest verifies.
	ck := ipv4Sum(srcIP, dstIP, 17, dgram)
	if ck == 0 {
		ck = 0xFFFF // a zero UDP checksum means "no checksum" in IPv4
	}
	binary.BigEndian.PutUint16(dgram[6:8], ck)

	var frames [][]byte
	for off := 0; off < len(dgram); {
		end := off + udpFwdFragChunk
		if end > len(dgram) {
			end = len(dgram)
		}
		more := end < len(dgram)
		frame := make([]byte, 14+udpFwdIPv4HeaderLen+(end-off))
		copy(frame[0:6], dstMAC)
		copy(frame[6:12], net.HardwareAddr{0x5a, 0x94, 0xef, 0xe4, 0x0c, 0xdd})
		binary.BigEndian.PutUint16(frame[12:14], 0x0800)
		ip := frame[14:]
		ip[0] = 0x45 // IPv4, IHL 5, no options
		binary.BigEndian.PutUint16(ip[2:4], uint16(udpFwdIPv4HeaderLen+(end-off)))
		binary.BigEndian.PutUint16(ip[4:6], fragID)
		// Flags/fragment-offset word: MF (0x2000) on all but the last
		// fragment; offset in 8-byte units (off is always a multiple
		// of 8: non-final chunks are udpFwdFragChunk=1480 bytes).
		fo := uint16(off/8) & 0x1FFF
		if more {
			fo |= 0x2000
		}
		binary.BigEndian.PutUint16(ip[6:8], fo)
		ip[8] = 64 // TTL
		ip[9] = 17 // UDP
		copy(ip[12:16], srcIP.To4())
		copy(ip[16:20], dstIP)
		// IPv4 header checksum, so far zero.
		hsum := uint32(0)
		for i := 0; i < udpFwdIPv4HeaderLen; i += 2 {
			hsum += uint32(ip[i])<<8 | uint32(ip[i+1])
		}
		for hsum>>16 != 0 {
			hsum = (hsum & 0xFFFF) + (hsum >> 16)
		}
		binary.BigEndian.PutUint16(ip[10:12], uint16(^hsum))
		copy(ip[udpFwdIPv4HeaderLen:], dgram[off:end])
		frames = append(frames, frame)
		off = end
	}
	return frames
}

func injectToVN(room *Room, boardMAC string, targetIP string, sport uint16, payload []byte) error {
	// Crafts 192.168.4.1:<sport> -> board:5683 and writes it/them
	// length-prefixed onto the room pipe (same framing as the hub writer,
	// serialized by vnPipeMu). Oversized datagrams go out as IPv4
	// fragments (see buildUDPForwardFrames) — no frame on this pipe may
	// exceed the 1500-byte link MTU.
	dstMAC, err := net.ParseMAC(boardMAC)
	if err != nil {
		return err
	}
	dstIP := net.ParseIP(targetIP)
	if dstIP == nil || dstIP.To4() == nil {
		return fmt.Errorf("bad target IP %q", targetIP)
	}
	if len(payload) > udpFwdMaxPayload {
		// Unrepresentable in a 16-bit UDP length field; the socket read
		// path cannot produce this, so this only guards direct callers.
		fmt.Printf("[Port Forward] UDP inject DROPPED: %d-byte payload exceeds max UDP/IPv4 payload %d (-> %s sport %d)\n", len(payload), udpFwdMaxPayload, targetIP, sport)
		return fmt.Errorf("payload %d bytes exceeds max UDP payload %d", len(payload), udpFwdMaxPayload)
	}
	fragID := uint16(atomic.AddUint32(&udpFwdFragID, 1))
	frames := buildUDPForwardFrames(dstMAC, dstIP, sport, payload, fragID)
	room.Lock()
	pipe := room.PipeToVN
	room.Unlock()
	if pipe == nil {
		return fmt.Errorf("room pipe gone")
	}
	fmt.Printf("[Port Forward] UDP inject %d bytes -> %s sport %d (room %s)\n", len(payload), targetIP, sport, room.SessionId)
	if len(frames) > 1 {
		fmt.Printf("[Port Forward] UDP inject fragmented at IPv4 MTU %d: %d fragments\n", nat64LinkMTU, len(frames))
	}
	vnPipeMu.Lock()
	defer vnPipeMu.Unlock()
	for _, frame := range frames {
		if werr := binary.Write(pipe, binary.BigEndian, uint32(len(frame))); werr != nil {
			return werr
		}
		if _, werr := pipe.Write(frame); werr != nil {
			return werr
		}
	}
	return nil
}

var (
	proxyLocksMutex sync.Mutex
	proxyLocks      = make(map[string]*sync.Mutex)
)

func getProxyLock(targetIP string) *sync.Mutex {
	proxyLocksMutex.Lock()
	defer proxyLocksMutex.Unlock()
	mu, ok := proxyLocks[targetIP]
	if !ok {
		mu = &sync.Mutex{}
		proxyLocks[targetIP] = mu
	}
	return mu
}

func handleProxy(clientConn net.Conn, targetIP string) {
	defer clientConn.Close()

	if globalVN == nil {
		return
	}

	// Single-threaded MCU HTTP servers (e.g. Arduino ESP32 WebServer) reset
	// parallel sockets from browsers (HTML + /favicon.ico + preconnects).
	// Serialize proxy connections per target IP so concurrent browser requests
	// queue cleanly instead of hitting connection reset errors.
	mu := getProxyLock(targetIP)
	mu.Lock()
	defer mu.Unlock()

	var destConn net.Conn
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		destConn, err = globalVN.Dial("tcp", fmt.Sprintf("%s:80", targetIP))
		if err == nil {
			break
		}
		if attempt < 2 {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if err != nil {
		fmt.Printf("[Port Forward] Failed to connect to %s:80 - %v\n", targetIP, err)
		return
	}
	defer destConn.Close()

	// Prevent a stalled browser keep-alive socket from holding the per-IP lock forever.
	_ = clientConn.SetDeadline(time.Now().Add(15 * time.Second))
	_ = destConn.SetDeadline(time.Now().Add(15 * time.Second))

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		_, _ = io.Copy(destConn, clientConn)
		if cw, ok := destConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, destConn)
		if cw, ok := clientConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	wg.Wait()
}
