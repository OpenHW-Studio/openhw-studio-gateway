package main

// Unified L2-hub client loop. EVERY board (ESP32, STM32F4, Pico/RP2350)
// speaks the same wire protocol here: binary Ethernet frames in, room
// broadcast + gVisor VN pipe out, plus the "RESET" text control (STM32
// path — also harmless for ESP32/Pico clients).
//
// Per-frame hook order (first claim wins; claim = skip VN pipe AND room
// broadcast):
//   0. Text controls: "RESET" (STM32 cli.mjs --connect rounds; also safe
//      for ESP32/Pico — tears down this room + drops the shared VN) and
//      "AP_OWNER" (exact string, no args — the sender claims .4.1 as a
//      guest soft AP before its first ARP announces it; see
//      room.ClaimAPOwner). Any other text is ignored.
//   1. snoopVStaRaw  (ESP32 Soft-AP 802.11 medium frames — vsta.go)
//      1b. Over-MTU Ethernet guard (drop >1514 B post-snooper frames,
//      ESP-NOW exempt; see maxGuestEthernetFrameBytes)
//   2. DHCP dport 67 (all boards — dhcp.go; never enters gVisor). In a
//      claimed-AP room the gateway does NOT serve leases to the AP
//      OWNER's own connection: the packet is broadcast to room peers
//      only, exactly like the ARP-yield branch, so the guest AP's own
//      DHCP server answers the relayed station (whose frames ride the
//      owner's WebSocket). Foreign clients in the same room still get
//      gateway leases (served silently, never broadcast to the AP) —
//      see shouldServeDHCP for the duplicate-offer trade-off.
//   3. sendARPReply  (gateway .4.1 ARP, all boards — dhcp.go)
//   4. divertUDPForward (CoAP-style UDP server replies — dhcp.go)
//   5. snoopIPv6     (ESP32 handcrafted IPv6 — ipv6.go)
//      handleICMPv6 + handleNAT64 (Pico NDP/NAT64 — icmpv6.go/nat64.go)
//      Selection rule (see ipv6.go): boards that completed the ESP32 SLAAC
//      handshake (unicast RA via raTargets) stay on the ESP32 path; all
//      other v6 frames use the Pico path. Both paths claim with `continue`.
//   6. ESP-NOW magic E5 50 4E 57 (room broadcast, never gVisor)
// Everything else: VN pipe feed + room broadcast (shared L2 hub) — EXCEPT
// AP-owned flows in a claimed-AP room, where feedVN is skipped (room
// broadcast only): gVisor owns the same .1 in this room, so feeding
// guest-AP frames makes it emit RSTs toward the guest server IP that
// abort the guest's HTTP connections. "AP-owned"= sender is the claiming
// client, or the frame touches the AP owner's learned MACs, or its IPv4
// source is .1 (see shouldFeedVN). Foreign flows in the same room still
// feed the VN. Unclaimed rooms are unchanged.

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/gorilla/websocket"
)

// gatewayIP is the gateway's own address on the room subnet. A guest
// soft AP (Pico W `WiFi.beginAP()`) hardcodes the SAME address for its
// AP netif, so a room may legitimately contain a board that owns .1.
// See room.APOwner / room.ClaimAPOwner and the ARP block in handleClient.
var gatewayIP = net.IPv4(192, 168, 4, 1)

// maxGuestFrameBytes caps one guest WebSocket binary message. Real guest
// Ethernet frames are <= ~1514 bytes (MTU 1500) and 802.11 medium frames
// only slightly larger; 16 KiB is a generous ceiling that stops a broken
// or hostile client from making the hub buffer unbounded frames.
const maxGuestFrameBytes = 16384

// maxGuestEthernetFrameBytes is the largest well-formed Ethernet frame on
// this hub's links: 14-byte header + the advertised 1500-byte MTU (RA MTU
// option, VN createConfig, nat64LinkMTU) = 1514 bytes — the same bound
// every gateway-originated path already emits (NAT64 segmentation,
// UDP-forward IPv4 fragmentation: no frame on a pipe exceeds 1514 B).
// A guest frame over this bound is never well-formed Ethernet here: there
// is no jumbo/VLAN/TSO-capture path on this hub, and a guest stack that
// wants >MTU delivery fragments at the IP layer itself (each fragment a
// <=1514 B frame, as the NAT64/UDP-forward paths do outbound). Before
// this guard such frames (up to the 16384 B WS cap) were fed verbatim to
// the length-prefixed VN pipe — which accepts them without a size check
// — and broadcast verbatim to room peers, whose NIC drivers can wedge on
// >MTU RX (the smsc95xx batch-drop class). Fragmenting a guest-originated
// L2 frame at the hub was rejected: the hub is a medium, not an IP
// endpoint; peers (802.11-originated and ESP-NOW paths share this loop)
// expect single medium frames, and rewriting a peer's frame into IP
// fragments would corrupt exactly the semantics the broadcast exists to
// carry. Drop + log + counter at ingress is the owning-layer fix.
//
// Placement: the drop runs in handleClient AFTER snoopVStaRaw claims the
// vsta paths (EPWF-marked frames and raw 802.11 management frames — all
// claimed there, never reaching this point) and explicitly exempts
// ESP-NOW magic frames below (raw-medium room broadcast, never VN).
// Everything after the snooper on this path is treated as Ethernet.
const maxGuestEthernetFrameBytes = 1514

// guestOversizeFrameDrops counts guest Ethernet frames dropped by the
// ingress MTU guard (atomic).
var guestOversizeFrameDrops uint64

// isEspNowFrame reports the ESP-NOW magic prefix (raw 802.11 medium
// frames relayed room-locally, never fed to gVisor).
func isEspNowFrame(msg []byte) bool {
	return len(msg) > 4 && msg[0] == 0xE5 && msg[1] == 0x50 && msg[2] == 0x4E && msg[3] == 0x57
}

// oversizeGuestEthernetFrame reports whether a post-snooper guest frame
// exceeds the Ethernet bound. ESP-NOW frames are exempt (see above);
// vsta/EPWF frames never reach this predicate (claimed by snoopVStaRaw).
func oversizeGuestEthernetFrame(msg []byte) bool {
	return len(msg) > maxGuestEthernetFrameBytes && !isEspNowFrame(msg)
}

// ClaimAPOwner records that `client` owns the gateway address (a guest
// soft AP). The room then stops answering ARP requests for .1 so the AP
// itself answers them. A change of owner resets the learned owner MAC
// set (room.apOwnerMACs) — stale MACs of a previous AP must not keep
// suppressing the VN feed after the claim moves.
func (r *Room) ClaimAPOwner(client *Client) {
	r.Lock()
	defer r.Unlock()
	if r.apOwner == client {
		return
	}
	r.apOwner = client
	r.apOwnerMACs = nil
	fmt.Printf("[Room %s] Board claims %s as a soft AP — the gateway yields ARP replies for it\n",
		r.SessionId, gatewayIP.String())
}

// APOwnerSet reports whether a board in this room owns the gateway address.
func (r *Room) APOwnerSet() bool {
	r.Lock()
	defer r.Unlock()
	return r.apOwner != nil
}

// isAPOwner reports whether `client` is the board that claimed .1.
func (r *Room) isAPOwner(client *Client) bool {
	if client == nil {
		return false
	}
	r.Lock()
	defer r.Unlock()
	return r.apOwner == client
}

// maxAPOwnerMACs bounds the learned owner-MAC set: the AP MAC plus the
// relayed station MACs seen on the owner's connection are a handful in
// every real topology; the cap just stops a misbehaving sender from
// growing the set without bound (owner-conn frames stay VN-skipped via
// the sender check regardless).
const maxAPOwnerMACs = 32

// learnAPOwnerMAC records a MAC seen on the AP owner's connection (its
// own AP MAC, plus relayed-station MACs transported over that socket).
// No-op for non-owners and once the cap is hit. These MACs let the VN
// predicate recognize AP-owned flows that arrive on a DIFFERENT client
// (a station board sharing the room talks to the AP MAC directly).
func (r *Room) learnAPOwnerMAC(client *Client, mac []byte) {
	if client == nil || len(mac) != 6 {
		return
	}
	r.Lock()
	defer r.Unlock()
	if r.apOwner != client {
		return
	}
	for _, m := range r.apOwnerMACs {
		if string(m) == string(mac) {
			return
		}
	}
	if len(r.apOwnerMACs) >= maxAPOwnerMACs {
		return
	}
	r.apOwnerMACs = append(r.apOwnerMACs, net.HardwareAddr(append([]byte(nil), mac...)))
}

// hasAPOwnerMAC reports whether mac is a learned AP-owner-side MAC.
func (r *Room) hasAPOwnerMAC(mac []byte) bool {
	if len(mac) != 6 {
		return false
	}
	r.Lock()
	defer r.Unlock()
	for _, m := range r.apOwnerMACs {
		if string(m) == string(mac) {
			return true
		}
	}
	return false
}

// shouldServeDHCP reports whether the gateway's own DHCP server (the
// handleDHCP hook below) should answer a dport-67 frame from `sender`.
//
// Scoping (claimed-AP room): only the AP OWNER's own connection yields
// — its DISCOVERs are broadcast to room peers only so the guest AP's
// DHCP server leases its relayed station (relayed-station frames ride
// the owner's WebSocket, ESP32 `wifiSta` topology). Foreign clients are
// still served, silently (handleDHCP replies only on the requester's
// socket and the DISCOVER is not broadcast), so the AP never sees a
// foreign DISCOVER and cannot issue a duplicate offer.
//
// Trade-off, honestly: a DISCOVER is L2 broadcast and the hub cannot
// distinguish "foreign board that happens to share this sessionId room"
// from "station board sharing the room with its AP" (Pico two-board
// topology) — both arrive on a non-owner socket. Per-client scoping
// therefore leases such a station from the GATEWAY (same .1 identity,
// same default pool) instead of the AP's DHCPS; AP-hosted TCP still
// works because the ARP-for-.1 yield below stays room-wide and the VN
// feed is MAC-scoped. The alternative (yield DHCP room-wide, as before)
// cannot coexist with serving foreign boards on one broadcast domain:
// two servers answering one DISCOVER is a duplicate-offer race.
func shouldServeDHCP(room *Room, sender *Client) bool {
	return !room.isAPOwner(sender)
}

// frameTouchesAPOwner reports whether an Ethernet frame belongs to the
// AP side of a claimed room: either MAC is a learned owner-side MAC, or
// its IPv4 source is the gateway address itself (.1 has exactly one
// owner in a claimed room, so a frame sourcing .1 is AP-originated by
// definition). Frames too short to parse as Ethernet are not AP-owned
// by this test (the sender check in shouldFeedVN still covers them).
func frameTouchesAPOwner(room *Room, msg []byte) bool {
	if len(msg) < 14 {
		return false
	}
	if room.hasAPOwnerMAC(msg[0:6]) || room.hasAPOwnerMAC(msg[6:12]) {
		return true
	}
	if len(msg) >= 34 && binary.BigEndian.Uint16(msg[12:14]) == 0x0800 &&
		net.IP(msg[26:30]).Equal(gatewayIP) {
		return true
	}
	return false
}

// shouldFeedVN reports whether a frame that reached the end of the hook
// chain should also be fed to the room's gVisor pipe. ESP-NOW frames
// never feed gVisor (raw 802.11 bytes). In a claimed-AP room, AP-owned
// flows never feed it either — gVisor owns the same .1 address in that
// room, so guest-AP traffic fed to it draws RSTs toward the guest
// server IP that abort its HTTP connections. AP-owned means: sent by
// the claiming client (AP-originated + relayed-station frames on its
// socket), or touching the owner's learned MACs (a station board on
// its own socket talking to the AP MAC), or sourcing .1. Every other
// frame in a claimed room — including foreign boards' traffic to the
// gateway's own services at .1 via the gateway MAC — still feeds the
// VN, so an unrelated board keeps host networking while an AP is up.
// Unclaimed rooms are unchanged (ESP-NOW aside).
func shouldFeedVN(room *Room, sender *Client, isEspNow bool, msg []byte) bool {
	if isEspNow {
		return false
	}
	if room.isAPOwner(sender) {
		return false
	}
	if !room.APOwnerSet() {
		return true
	}
	return !frameTouchesAPOwner(room, msg)
}

// handleClient reads Ethernet frames from a specific WebSocket client and multiplexes them.
func handleClient(client *Client, room *Room) {
	defer func() { removeClient(client, room) }()
	// Hard read cap at the socket: without it, ReadMessage buffers a
	// whole oversize/compressed message into memory before the
	// maxGuestFrameBytes drop below ever runs (memory-exhaustion DoS
	// from any guest client). Exceeding it errors the read loop and
	// the client is removed like any disconnect.
	client.Conn.SetReadLimit(maxGuestFrameBytes)

	// Ping/Pong Timeout Setup
	pongWait := 60 * time.Second
	pingPeriod := 50 * time.Second

	client.Conn.SetReadDeadline(time.Now().Add(pongWait))
	client.Conn.SetPongHandler(func(string) error {
		client.Conn.SetReadDeadline(time.Now().Add(pongWait))
		return nil
	})

	clientCtx, clientCancel := context.WithCancel(context.Background())
	defer clientCancel()

	go func() {
		ticker := time.NewTicker(pingPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-clientCtx.Done():
				return
			case <-room.Ctx.Done():
				return
			case <-ticker.C:
				client.WriteMutex.Lock()
				err := client.Conn.WriteMessage(websocket.PingMessage, nil)
				client.WriteMutex.Unlock()
				if err != nil {
					client.Conn.Close()
					return
				}
			}
		}
	}()

	for {
		messageType, msg, err := client.Conn.ReadMessage()
		if err != nil {
			fmt.Printf("WebSocket Read Error: %v\n", err)
			return
		}

		// Control message (STM32 cli.mjs --connect mode between firmware
		// rounds): tear down this room and drop the shared gVisor stack
		// so the next connection starts with a clean session table.
		if messageType == websocket.TextMessage {
			// Explicit guest-AP claim (exact string, no args): the
			// sender owns 192.168.4.1 in this room. Cheap and strictly
			// weaker than "RESET" below (which any room member can
			// already use to tear the room down), and it closes the
			// race where a relayed station's DHCP DISCOVER arrives
			// before the AP's first ARP-with-sender-.1 has taught the
			// gateway the claim. ARP-snooping (below) remains as the
			// implicit claim path.
			if string(msg) == "AP_OWNER" {
				room.ClaimAPOwner(client)
				continue
			}
			if string(msg) == "RESET" {
				fmt.Printf("[Network Gateway] RESET requested for room %s — clearing gVisor session state\n", room.SessionId)
				room.Cancel()
				if room.PipeToVN != nil {
					room.PipeToVN.Close()
				}
				roomsMutex.Lock()
				delete(rooms, room.SessionId)
				roomsMutex.Unlock()
				globalVNMutex.Lock()
				globalVN = nil
				globalVNMutex.Unlock()
				client.Conn.Close()
				return
			}
			continue
		}

		if messageType == websocket.BinaryMessage {
			if len(msg) > maxGuestFrameBytes {
				fmt.Printf("[Room %s] Dropping oversized guest frame (%d bytes > %d cap)\n", room.SessionId, len(msg), maxGuestFrameBytes)
				continue
			}
			// (1) Virtual Soft-AP stations FIRST (ESP32 path): EPWF-marked
			// worker-tap 802.11 medium frames + raw py-vsta mgmt frames
			// must never reach the Ethernet log/parse below (their bytes
			// misparse as dst/src/ethertype) nor the VN pipe (gVisor
			// chokes — the pipe is the shared hub<->gVisor ETHERNET
			// channel). snoopVStaRaw claims them (skips pipe AND room
			// broadcast); gateway-originated 802.11 is re-broadcast to
			// room peers via DIRECT WebSocket in vstaDeliverBeacon —
			// never the pipe.
			if snoopVStaRaw(msg, client, room) {
				continue
			}
			// (1b) Over-MTU Ethernet guard: everything the vsta snooper
			// did not claim is Ethernet on this hub (ESP-NOW exempt —
			// see oversizeGuestEthernetFrame). Drop before any hook,
			// MAC learning, VN feed, or room broadcast can relay it.
			// Non-fatal: the sender stays connected and its legal
			// frames still flow.
			if oversizeGuestEthernetFrame(msg) {
				n := atomic.AddUint64(&guestOversizeFrameDrops, 1)
				fmt.Printf("[Room %s] Dropping oversized guest Ethernet frame (%d bytes > %d max on the 1500 MTU; drop #%d)\n", room.SessionId, len(msg), maxGuestEthernetFrameBytes, n)
				continue
			}
			if len(msg) >= 14 {
				dst := msg[0:6]
				src := msg[6:12]
				ethType := binary.BigEndian.Uint16(msg[12:14])
				fmt.Printf("[%s] [ESP32 -> Hub] >> Eth Frame (dst=%x, src=%x, type=0x%04x, len=%d)\n", time.Now().Format("15:04:05.000"), dst, src, ethType, len(msg))
				// Learn this client's guest MAC(s) so its DHCP lease can be
				// released on disconnect (releaseLeasesForClient). Only
				// real Ethernet ethertypes: ESP-NOW/raw frames carry no
				// Ethernet header to learn from.
				switch ethType {
				case 0x0800, 0x0806, 0x86DD:
					client.learnMAC(src)
				}
			}
			logDNSFrame("guest->gw", msg)

			// Learn owner-side MACs (AP MAC + relayed station MACs) from
			// the claiming client's own Ethernet frames, so the VN
			// predicate can recognize AP-owned flows arriving on other
			// sockets. Ethertype-gated: ESP-NOW/raw frames carry no
			// Ethernet header to learn from (vsta frames were claimed
			// above; ESP-NOW never feeds VN anyway).
			if len(msg) >= 14 && room.isAPOwner(client) {
				switch binary.BigEndian.Uint16(msg[12:14]) {
				case 0x0800, 0x0806, 0x86DD:
					room.learnAPOwnerMAC(client, msg[6:12])
				}
			}

			// Intercept DHCP Packets
			packet := gopacket.NewPacket(msg, layers.LayerTypeEthernet, gopacket.Default)
			if arpLayer := packet.Layer(layers.LayerTypeARP); arpLayer != nil {
				arp, _ := arpLayer.(*layers.ARP)
				// Learn who owns the gateway address: a room member that
				// puts 192.168.4.1 in the SENDER protocol address claims
				// it — that is a guest soft AP (the arduino-pico WiFi
				// library hardcodes the AP netif to .1). Once claimed,
				// the gateway stops answering .1 ARP requests so the AP
				// itself can answer them.
				if net.IP(arp.SourceProtAddress).Equal(gatewayIP) {
					room.ClaimAPOwner(client)
					// The claim frame also teaches the AP's MAC.
					room.learnAPOwnerMAC(client, arp.SourceHwAddress)
				}
				// Answer ARP for the gateway IP right here: gVisor's cold
				// stack can take ~1s to answer its first ARP, which breaks
				// the board's first reply of a session (it ARPs, hears
				// nothing, and drops the frame).
				if arp.Operation == layers.ARPRequest &&
					net.IP(arp.DstProtAddress).Equal(gatewayIP) {
					if room.APOwnerSet() {
						// A soft AP owns .1 in this room: do NOT steal the
						// reply. Forward the request to the room only
						// (never to gVisor — it would answer with the
						// gateway MAC and overwrite the AP's answer in
						// the requester's ARP cache) and let the AP
						// answer for itself. This yield intentionally
						// stays ROOM-WIDE (not scoped to the claiming
						// client): .1 has exactly one identity per room,
						// so ANY client's ARP for .1 — including a
						// station board on its own socket — must reach
						// the AP; answering it from the gateway would
						// poison every requester's ARP cache alike.
						broadcastOthers(room, client, msg)
						continue
					}
					sendARPReply(client, arp)
					// Also hand the request to the room: if a soft AP is
					// up it must see the request — its answer is what
					// teaches the gateway that .1 belongs to a board
					// (the next request is then routed to the AP instead
					// of the gateway).
					broadcastOthers(room, client, msg)
					continue
				}
			}
			if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
				udp, _ := udpLayer.(*layers.UDP)
				if udp.DstPort == 67 {
					if !shouldServeDHCP(room, client) {
						// The AP owner's own connection (its relayed
						// station leases from the guest AP's DHCP
						// server, which owns .1 in this room):
						// broadcast to room peers only (never gVisor,
						// never a gateway lease) — same yield as the
						// ARP branch above. Foreign clients are served
						// silently below (never broadcast to the AP,
						// so no duplicate offers) — see shouldServeDHCP.
						broadcastOthers(room, client, msg)
						continue
					}
					handleDHCP(msg, packet, client, room)
					continue // DO NOT forward to gVisor or other clients!
				}
			}

			// UDP-forward replies: board -> 192.168.4.1:<alloc> are relayed
			// to the mapped host client, never entering gVisor (nothing
			// listens for them there). See dhcp.go handleUDPProxy.
			if divertUDPForward(packet, room) {
				continue
			}

			// IPv6 gateway services. TWO realms share ethertype 0x86DD:
			// ESP32 (snoopIPv6 — fd00::1 + EUI-64 link-local, unicast RA
			// for its LWIP multicast filter) and Pico (handleICMPv6 +
			// handleNAT64 — fe80::1, fd00:4::1 incl. RDNSS, WKP NAT64).
			// snoopIPv6 claims ONLY ESP32-realm destinations (its RS case
			// answers multicast solicits with a unicast RA, which is how
			// the ESP32 path learns boards); everything else falls to the
			// Pico path, then to room broadcast + gVisor like before.
			// Isolated sbc- rooms use the Pico-style realm with their own
			// per-session prefix (handleICMPv6Room below); the ESP32
			// unicast-RA path must not claim their Router Solicitations
			// (a Linux guest's RS would otherwise be answered with the
			// fd00::/64 ESP realm, no RDNSS, no per-session isolation).
			if !isSbcIsolatedRoom(room) && snoopIPv6(msg, client, room) {
				continue
			}
			if len(msg) >= 14 && binary.BigEndian.Uint16(msg[12:14]) == 0x86DD {
				if handleICMPv6Room(msg, client, room) {
					continue
				}
				if handleNAT64(msg, client, room) {
					continue
				}
			}

			// ESP-NOW medium frames (magic-prefixed raw 802.11): broadcast
			// to room peers but NEVER feed gVisor (it would choke on the
			// 802.11 bytes as Ethernet). Peers strip the magic on receipt.
			isEspNow := isEspNowFrame(msg)
			if shouldFeedVN(room, client, isEspNow, msg) {
				// 1. Send frame to gVisor stack (skipped for ESP-NOW
				// frames and AP-owned flows in claimed-AP rooms —
				// see shouldFeedVN)
				if err := feedVN(room, msg); err != nil {
					fmt.Printf("[Room %s] Pipe Write Error: %v\n", room.SessionId, err)
					return
				}
			}

			// 2. Broadcast frame to all *other* clients (Layer 2 Hub logic)
			broadcastOthers(room, client, msg)
		}
	}
}
