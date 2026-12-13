package main

// Shared room/hub core: ONE gateway binary serves ESP32 + STM32F4 +
// Pico/RP2350 boards in the same room model. Every board speaks the same
// L2-hub protocol (binary Ethernet frames over ws, BOARD_IP/PORT_FORWARD
// text announcements, sessionId rooms), so rooms, the gVisor VN, the
// VN pipe, and the two fan-out/fan-in loops are board-agnostic.
//
// Board-specific frame hooks plug into handleClient (hub.go) in a fixed
// order; each hook returns true when it consumed the frame (caller must
// then skip the VN pipe AND the room broadcast for it):
//   1. vstaSnoop     (ESP32 Soft-AP 802.11 medium frames — vsta.go)
//   2. udpForwardDivert (CoAP-style UDP server replies — dhcp.go)
//   3. ipv6Snoop     (ESP32 handcrafted IPv6 — ipv6.go; Pico NAT64 — nat64.go)
//   4. espNowisiones  (ESP-NOW magic frames — hub.go)
// Everything else flows to the VN pipe + room broadcast as before.

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/virtualnetwork"
	"github.com/gorilla/websocket"
)

// Client is one WebSocket connection (any board).
type Client struct {
	Conn       *websocket.Conn
	WriteMutex sync.Mutex
	// seenMACs are the Ethernet source MACs learned from this client's
	// frames (its own guest NIC, plus any station MACs relayed over an AP
	// owner's socket). The DHCP leases for these MACs are released when
	// the client disconnects (see releaseLeasesForClient).
	seenMu   sync.Mutex
	seenMACs map[string]net.HardwareAddr
	// DHCP lease-attempt rate state (see clientDHCPAllowed in dhcp.go):
	// fixed-window counter bounding pool burn from one connection.
	dhcpMu       sync.Mutex
	dhcpWinStart time.Time
	dhcpCount    int
}

func (c *Client) learnMAC(mac []byte) {
	if c == nil || len(mac) != 6 {
		return
	}
	c.seenMu.Lock()
	defer c.seenMu.Unlock()
	if c.seenMACs == nil {
		c.seenMACs = make(map[string]net.HardwareAddr)
	}
	s := net.HardwareAddr(mac).String()
	if _, ok := c.seenMACs[s]; !ok && len(c.seenMACs) < 64 {
		c.seenMACs[s] = net.HardwareAddr(append([]byte(nil), mac...))
	}
}

func (c *Client) learnedMACs() []net.HardwareAddr {
	if c == nil {
		return nil
	}
	c.seenMu.Lock()
	defer c.seenMu.Unlock()
	out := make([]net.HardwareAddr, 0, len(c.seenMACs))
	for _, m := range c.seenMACs {
		out = append(out, m)
	}
	return out
}

// releaseLeasesForClient drops every DHCP lease this client learned MACs
// for — from the room pool (public mode) and from the shared global pool
// (local mode) — logging each release. Pool addresses are handed out
// monotonically (wrapping at .250), so a released address is not reused
// until the pool wraps. Returns one description per released lease.
func releaseLeasesForClient(room *Room, client *Client) []string {
	var released []string
	// UDP forward listeners to close with released leases, by their
	// (scope, IP) key: a room-pool lease's listener is scoped to this
	// room, a shared-pool lease's to the shared scope — closing one
	// scope's listener must never close (or leave) the other's.
	var deadUDPKeys []string
	macs := client.learnedMACs()
	if room != nil {
		room.Lock()
		for _, mac := range macs {
			if ip, ok := room.MacToIP[mac.String()]; ok {
				delete(room.MacToIP, mac.String())
				released = append(released, fmt.Sprintf("%s=%s (room %s pool)", mac, ip, room.SessionId))
				deadUDPKeys = append(deadUDPKeys, udpFwdKey(room, ip.String()))
			}
		}
		room.Unlock()
	}
	var deadTCP []net.Listener
	dhcpMutex.Lock()
	for _, mac := range macs {
		if ip, ok := globalMacToIP[mac.String()]; ok {
			delete(globalMacToIP, mac.String())
			released = append(released, fmt.Sprintf("%s=%s (shared pool)", mac, ip))
			// Close this IP's forward listeners with the lease: without
			// this every released address leaked a TCP listener goroutine
			// and a UDP proxy loop for the life of the gateway process.
			ipStr := ip.String()
			if ln, ok := globalIPListeners[ipStr]; ok {
				deadTCP = append(deadTCP, ln)
				delete(globalIPListeners, ipStr)
				delete(globalIPToPort, ipStr)
				deadUDPKeys = append(deadUDPKeys, udpFwdSharedKey(ipStr))
			}
		}
	}
	dhcpMutex.Unlock()
	for _, ln := range deadTCP {
		ln.Close()
	}
	if len(deadUDPKeys) > 0 {
		udpFwdMu.Lock()
		var deadUDP []*net.UDPConn
		for _, key := range deadUDPKeys {
			if l, ok := udpFwdListeners[key]; ok {
				deadUDP = append(deadUDP, l.uconn)
				delete(udpFwdListeners, key)
			}
		}
		udpFwdMu.Unlock()
		for _, uc := range deadUDP {
			uc.Close()
		}
	}
	for _, r := range released {
		fmt.Printf("[DHCP] Lease released on disconnect: %s\n", r)
	}
	return released
}

// Room is one L2 hub segment: a set of board connections sharing a gVisor
// VN plus an optional per-room NAT64 engine (Pico path).
type Room struct {
	sync.Mutex
	SessionId string
	VN        *virtualnetwork.VirtualNetwork
	Clients   map[*Client]bool
	PipeToVN  net.Conn
	Ctx       context.Context
	Cancel    context.CancelFunc
	NextIP    byte
	MacToIP   map[string]net.IP
	NAT64     *Nat64Engine
	// Isolated is true for per-room-VN rooms outside public mode (sbc-
	// sessions, see flags.go): own gVisor VN, own DHCP pool, no shared-L2
	// reachability to any other room.
	Isolated bool
	// V6Prefix/V6GwULA are the per-session IPv6 realm for isolated sbc-
	// rooms (fd00:1x::/64-style ULA, gateway at ::1): allocated at room
	// creation, released with the room on disconnect. Nil/zero for other
	// rooms, which use the shared Pico realm (fd00:4::/64).
	V6Prefix net.IP
	V6GwULA  net.IP

	// apOwner is the board that CLAIMS the gateway address (192.168.4.1)
	// for itself — a guest soft AP (Pico W `WiFi.beginAP()` hardcodes the
	// AP netif to .1, the same address the gateway hands out). While a
	// room has an apOwner the gateway must NOT answer ARP requests for
	// .1 with its own MAC: that would steal the request from the real
	// owner and the joining STA could never reach the AP-hosted server
	// (this ARP yield is room-wide and unscopable — .1 has one identity
	// per room; see hub.go). DHCP and the gVisor VN feed yield only to
	// AP-owned traffic (the claiming client's frames + frames touching
	// its learned MACs, see shouldServeDHCP/shouldFeedVN in hub.go):
	// the AP's own DHCP server leases its relayed station, and gVisor
	// (which owns the same .1 in this room) must not RST the guest's
	// connections — while foreign boards in the room keep gateway DHCP
	// and host networking. The claim is learned from the member's own
	// frames or the explicit "AP_OWNER" text control (see hub.go).
	apOwner *Client

	// apOwnerMACs are the Ethernet MACs learned on the apOwner's
	// connection (the AP MAC itself + relayed-station MACs riding that
	// socket), used to recognize AP-owned flows arriving on other
	// clients. Cleared when the claim moves or the owner disconnects.
	apOwnerMACs []net.HardwareAddr
}

var (
	roomsMutex sync.Mutex
	rooms      = make(map[string]*Room)
	globalVN   *virtualnetwork.VirtualNetwork
	// globalVNMutex serializes lazy creation/teardown of the shared VN
	// (STM32 path RESET handler + proxy dial path). The ESP32 path grew
	// without it (roomsMutex only); keep the mutex here so both paths
	// share one discipline.
	globalVNMutex sync.RWMutex
)

func connLoopback() (net.Conn, net.Conn, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, nil, err
	}
	conn2, err := listener.Accept()
	listener.Close()
	return conn, conn2, err
}

// gvisorToClientsLoop reads Ethernet frames from gVisor and broadcasts them to all connected clients in the room.
func gvisorToClientsLoop(room *Room) {
	for {
		var length uint32
		err := binary.Read(room.PipeToVN, binary.BigEndian, &length)
		if err != nil {
			fmt.Printf("[Room %s] Pipe Read Error (size): %v\n", room.SessionId, err)
			return
		}

		buf := make([]byte, length)
		_, err = io.ReadFull(room.PipeToVN, buf)
		if err != nil {
			fmt.Printf("[Room %s] Pipe Read Error (data): %v\n", room.SessionId, err)
			return
		}

		if len(buf) >= 14 {
			dst := buf[0:6]
			src := buf[6:12]
			ethType := binary.BigEndian.Uint16(buf[12:14])
			fmt.Printf("[%s] [gVisor -> Hub] << Eth Frame (dst=%x, src=%x, type=0x%04x, len=%d)\n", time.Now().Format("15:04:05.000"), dst, src, ethType, length)
		}
		logDNSFrame("gw->guest", buf)

		// Broadcast frame to all clients
		room.Lock()
		targets := make([]*Client, 0, len(room.Clients))
		for client := range room.Clients {
			targets = append(targets, client)
		}
		room.Unlock()

		for _, client := range targets {
			client.WriteMutex.Lock()
			err = client.Conn.WriteMessage(websocket.BinaryMessage, buf)
			client.WriteMutex.Unlock()
			if err != nil {
				fmt.Printf("[Room %s] Client Write Error: %v\n", room.SessionId, err)
			}
		}
	}
}

// broadcastOthers relays one frame to every room peer except the sender.
func broadcastOthers(room *Room, sender *Client, msg []byte) {
	room.Lock()
	targets := make([]*Client, 0, len(room.Clients))
	for otherClient := range room.Clients {
		if otherClient != sender {
			targets = append(targets, otherClient)
		}
	}
	room.Unlock()

	for _, otherClient := range targets {
		otherClient.WriteMutex.Lock()
		otherClient.Conn.WriteMessage(websocket.BinaryMessage, msg)
		otherClient.WriteMutex.Unlock()
	}
}

// feedVN writes one frame length-prefixed onto the room pipe (serialized
// by vnPipeMu — see dhcp.go).
func feedVN(room *Room, msg []byte) error {
	room.Lock()
	pipe := room.PipeToVN
	room.Unlock()

	if pipe == nil {
		return fmt.Errorf("room pipe gone")
	}
	vnPipeMu.Lock()
	defer vnPipeMu.Unlock()
	if err := binary.Write(pipe, binary.BigEndian, uint32(len(msg))); err != nil {
		return err
	}
	_, err := pipe.Write(msg)
	return err
}

// removeClient unlinks a client; when the room empties it tears down the
// VN session (per-room VN in public mode is room-owned; the shared global
// VN survives — only the room mapping is dropped).
func removeClient(client *Client, room *Room) {
	client.Conn.Close()
	room.Lock()
	delete(room.Clients, client)
	isEmpty := len(room.Clients) == 0
	// A soft AP that left the room releases the gateway address back to
	// the gateway (the next ARP for .1 is answered by the gateway again),
	// and its learned MACs are forgotten so no traffic stays VN-skipped
	// under a stale claim.
	if room.apOwner == client {
		room.apOwner = nil
		room.apOwnerMACs = nil
	}
	room.Unlock()
	// Release this client's DHCP leases (both pools; only one holds any
	// given lease depending on mode) so the addresses return to the pool
	// and a reconnecting guest is leased afresh.
	releaseLeasesForClient(room, client)
	fmt.Println("[Network Gateway] Client disconnected.")

	if isEmpty {
		// Close this room's own scoped UDP forward listeners with its VN
		// (no-op for shared rooms): a recreated room reusing the
		// SessionId binds fresh listeners instead of inheriting a
		// binding into the dead room's pipe.
		closeUDPFwdListenersForRoom(room)
		if isSbcIsolatedRoom(room) && len(room.V6Prefix) == 16 {
			fmt.Printf("[IPv6] Released per-session prefix %s/64 for room %s\n", room.V6Prefix.Mask(net.CIDRMask(64, 128)), room.SessionId)
		}
		fmt.Printf("[Room %s] Empty! Cleaning up virtual network...\n", room.SessionId)
		room.Cancel() // Stop vn.AcceptQemu
		if room.PipeToVN != nil {
			room.PipeToVN.Close() // Stop gvisorToClientsLoop
		}

		roomsMutex.Lock()
		delete(rooms, room.SessionId)
		roomsMutex.Unlock()
	}
}
