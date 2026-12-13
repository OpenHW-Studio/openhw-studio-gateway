package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/gorilla/websocket"
)

// IPv6 gateway identity (mirrors the emulator fake network so guests see
// one consistent router whether fake services or the gateway answer).
var (
	gwMAC6 = net.HardwareAddr{0x5a, 0x94, 0xef, 0xe4, 0x0c, 0xdd}
	gwLL   = net.ParseIP("fe80::1").To16()
	gwULA  = net.ParseIP("fd00:4::1").To16()
	ip6Pre = net.IP([]byte{0xFD, 0x00, 0x00, 0x04, 0, 0, 0, 0})
	ip6All = net.ParseIP("ff02::1").To16()
	ip6Uns = net.IP(make([]byte, 16))
	mcAll  = net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}
)

func icmp6Sum(src, dst net.IP, pl []byte) uint16 {
	sum := uint32(0)
	for i := 0; i < 16; i += 2 {
		sum += uint32(src[i])<<8 | uint32(src[i+1])
		sum += uint32(dst[i])<<8 | uint32(dst[i+1])
	}
	sum += uint32(len(pl))
	sum += 58
	for i := 0; i+1 < len(pl); i += 2 {
		sum += uint32(pl[i])<<8 | uint32(pl[i+1])
	}
	if len(pl)&1 != 0 {
		sum += uint32(pl[len(pl)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return uint16(^sum & 0xFFFF)
}

// icmp6Start lays out ETH+IPv6 headers, returns offset of the ICMPv6 body.
func icmp6Start(buf []byte, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, icmpLen int) int {
	off := 0
	copy(buf[off:], dstMAC)
	off += 6
	copy(buf[off:], gwMAC6)
	off += 6
	buf[off], buf[off+1] = 0x86, 0xDD
	off += 2
	buf[off], buf[off+1], buf[off+2], buf[off+3] = 0x60, 0, 0, 0
	off += 4
	binary.BigEndian.PutUint16(buf[off:], uint16(icmpLen))
	off += 2
	buf[off], buf[off+1] = 58, 255 // ICMPv6, hop limit 255 (NDP)
	off += 2
	copy(buf[off:], srcIP.To16())
	off += 16
	copy(buf[off:], dstIP.To16())
	off += 16
	return off // == 54
}

func icmp6Send(client *Client, frame []byte) {
	client.WriteMutex.Lock()
	client.Conn.WriteMessage(websocket.BinaryMessage, frame)
	client.WriteMutex.Unlock()
}

// roomV6ULA returns the gateway IPv6 address for a room: the per-session
// ULA for isolated sbc- rooms, the shared Pico-realm ULA otherwise.
func roomV6ULA(room *Room) net.IP {
	if isSbcIsolatedRoom(room) && len(room.V6GwULA) == 16 {
		return room.V6GwULA
	}
	return gwULA
}

// roomV6Prefix8 returns the first 8 bytes of the room's SLAAC prefix:
// the per-session prefix for isolated sbc- rooms, fd00:4:: otherwise.
func roomV6Prefix8(room *Room) []byte {
	if isSbcIsolatedRoom(room) && len(room.V6Prefix) >= 8 {
		return room.V6Prefix[:8]
	}
	return ip6Pre
}

// buildRA lays out a Router Advertisement to dstIP/dstMAC with the
// fd00:4::/64 SLAAC prefix (same bytes as the RS-triggered reply) plus
// an RDNSS option pointing at the gateway ULA, so v6-only guests learn
// the DNS64 resolver (fd00:4::1) from SLAAC alone.
func buildRA(dstIP net.IP, dstMAC net.HardwareAddr) []byte {
	return buildRAFor(dstIP, dstMAC, ip6Pre, gwULA)
}

// buildRAFor is buildRA with an explicit SLAAC prefix (first 8 bytes)
// and RDNSS resolver — the per-session realm an isolated sbc- room
// advertises (its own fd00:1x::/64 + its own ULA DNS64 resolver).
func buildRAFor(dstIP net.IP, dstMAC net.HardwareAddr, prefix8 []byte, dnsIP net.IP) []byte {
	frame := make([]byte, 256)
	off := icmp6Start(frame, dstMAC, gwLL, dstIP, 88)
	io := off
	frame[off], frame[off+1] = 134, 0 // RA
	off += 2
	off += 2        // checksum later
	frame[off] = 64 // cur hop limit
	off++
	frame[off] = 0 // M/O flags
	off++
	binary.BigEndian.PutUint16(frame[off:], 1800) // router lifetime
	off += 2
	off += 8                        // reachable + retrans
	frame[off], frame[off+1] = 1, 1 // source link-layer
	off += 2
	copy(frame[off:], gwMAC6)
	off += 6
	frame[off], frame[off+1] = 3, 4 // prefix info
	frame[off+2] = 64
	frame[off+3] = 0xC0 // L + A (SLAAC)
	off += 4
	binary.BigEndian.PutUint32(frame[off:], 86400) // valid
	off += 4
	binary.BigEndian.PutUint32(frame[off:], 14400) // preferred
	off += 4
	off += 4 // reserved
	copy(frame[off:], prefix8)
	off += 8
	for i := 0; i < 8; i++ {
		frame[off] = 0
		off++
	}
	frame[off], frame[off+1] = 5, 1 // MTU
	frame[off+2], frame[off+3] = 0, 0
	off += 4
	binary.BigEndian.PutUint32(frame[off:], 1500)
	off += 4
	frame[off], frame[off+1] = 25, 3 // RDNSS, len 3 (24B)
	off += 2
	off += 2                                     // reserved
	binary.BigEndian.PutUint32(frame[off:], 600) // lifetime
	off += 4
	copy(frame[off:], dnsIP) // DNS64 resolver (room ULA for sbc- rooms)
	off += 16
	cs := icmp6Sum(gwLL, dstIP, frame[io:off])
	binary.BigEndian.PutUint16(frame[io+2:], cs)
	return frame[:off]
}

// raTickerLoop multicasts an unsolicited RA (all-nodes) to room members
// every few seconds so timer-less stacks (no RS) still learn the prefix
// via SLAAC. Stops with the room context.
func raTickerLoop(room *Room) {
	t := time.NewTicker(7 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-room.Ctx.Done():
			return
		case <-t.C:
			frame := buildRA(ip6All, mcAll)
			if isSbcIsolatedRoom(room) {
				frame = buildRAFor(ip6All, mcAll, roomV6Prefix8(room), roomV6ULA(room))
			}
			room.Lock()
			targets := make([]*Client, 0, len(room.Clients))
			for client := range room.Clients {
				targets = append(targets, client)
			}
			room.Unlock()
			for _, client := range targets {
				client.WriteMutex.Lock()
				err := client.Conn.WriteMessage(websocket.BinaryMessage, frame)
				client.WriteMutex.Unlock()
				if err != nil {
					fmt.Printf("[Room %s] RA write error: %v\n", room.SessionId, err)
				}
			}
		}
	}
}

// handleICMPv6 answers Router Solicitations (RA with the fd00:4::/64 SLAAC
// prefix), Neighbor Solicitations for gateway addresses (NA), and Echo
// Requests to gateway addresses. Returns true if handled (caller skips
// the gVisor uplink); anything else falls through to room broadcast.
func handleICMPv6(msg []byte, client *Client) bool {
	return handleICMPv6Room(msg, client, nil)
}

// handleICMPv6Room is handleICMPv6 with the room's IPv6 realm: isolated
// sbc- rooms get their per-session prefix/ULA (RA prefix + RDNSS, NA and
// echo for their ULA); other rooms keep the shared Pico realm.
func handleICMPv6Room(msg []byte, client *Client, room *Room) bool {
	ula := roomV6ULA(room)
	if len(msg) < 14+40+8 {
		return false
	}
	if binary.BigEndian.Uint16(msg[12:14]) != 0x86DD {
		return false
	}
	ip6 := msg[14:]
	if ip6[0]>>4 != 6 || ip6[6] != 58 {
		return false
	}
	ic := ip6[40:]
	icmpLen := len(msg) - 14 - 40
	srcMAC := net.HardwareAddr(msg[6:12])
	srcIP := net.IP(ip6[8:24])

	frame := make([]byte, 256)

	switch ic[0] {
	case 133: // Router Solicitation -> Advertisement
		dstIP := srcIP
		dstMAC := srcMAC
		if srcIP.Equal(ip6Uns) {
			dstIP = ip6All
			dstMAC = mcAll
		}
		frame := buildRAFor(dstIP, dstMAC, roomV6Prefix8(room), ula)
		fmt.Printf("[ICMPv6] RS -> RA (%dB) prefix=%x gw=%s\n", len(frame), roomV6Prefix8(room), ula)
		icmp6Send(client, frame)
		return true

	case 135: // Neighbor Solicitation for a gateway address -> NA
		if icmpLen < 28 {
			return false
		}
		tgt := net.IP(ic[8:24])
		var gw net.IP
		if tgt.Equal(gwLL) {
			gw = gwLL
		} else if tgt.Equal(ula) {
			gw = ula
		} else {
			return false
		}
		off := icmp6Start(frame, srcMAC, gw, srcIP, 32)
		io := off
		frame[off], frame[off+1] = 136, 0 // NA
		off += 2
		off += 2          // checksum later
		frame[off] = 0x60 // solicited + override
		off++
		off += 3 // reserved
		copy(frame[off:], tgt)
		off += 16
		frame[off], frame[off+1] = 2, 1 // target link-layer
		off += 2
		copy(frame[off:], gwMAC6)
		off += 6
		cs := icmp6Sum(gw, srcIP, frame[io:off])
		binary.BigEndian.PutUint16(frame[io+2:], cs)
		fmt.Printf("[ICMPv6] NS(%s) -> NA\n", tgt)
		icmp6Send(client, frame[:off])
		return true

	case 128: // Echo Request to a gateway address -> Echo Reply
		dst := net.IP(ip6[24:40])
		if !dst.Equal(gwLL) && !dst.Equal(ula) {
			return false
		}
		if icmpLen < 8 {
			return false
		}
		// Size the reply from the actual echo body — the shared 256-byte
		// frame above is only big enough for the fixed-size NA, and
		// slicing a >~200-byte echo reply out of it panicked the
		// gateway (round 7). A body past the advertised 1500-byte IPv6
		// MTU (a kernel ping6 on this link never emits one unfragmented;
		// only a crafted sender can) is answered short: truncated at
		// the MTU-derived max body (1500-byte IPv6 packet − 40-byte
		// header = 1460) with the IPv6 length field and checksum
		// recomputed over the short body, so the reply is always a
		// well-formed frame of <=1514 bytes — never oversized, never
		// malformed.
		bodyLen := icmpLen
		if maxBody := nat64LinkMTU - nat64IPv6HeaderLen; bodyLen > maxBody {
			fmt.Printf("[ICMPv6] Echo body %dB over MTU-derived max %d, replying short\n", bodyLen, maxBody)
			bodyLen = maxBody
		}
		eframe := make([]byte, 54+bodyLen)
		off := icmp6Start(eframe, srcMAC, dst, srcIP, bodyLen)
		io := off
		eframe[off] = 129 // Echo Reply
		off++
		eframe[off] = 0 // code
		off++
		off += 2 // checksum later
		copy(eframe[off:], ic[4:bodyLen])
		off += bodyLen - 4
		cs := icmp6Sum(dst, srcIP, eframe[io:off])
		binary.BigEndian.PutUint16(eframe[io+2:], cs)
		fmt.Printf("[ICMPv6] Echo -> Reply (%dB)\n", off)
		icmp6Send(client, eframe[:off])
		return true
	}
	return false
}
