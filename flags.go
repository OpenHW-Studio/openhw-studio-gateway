package main

// Single-binary configuration: one gateway serves ESP32 + STM32F4 +
// Pico/RP2350 boards at the same time ("when the gateway is running I can
// use all three boards with all features").
//
// Ports (defaults; env-overridable so three legacy instances can still run
// side by side during migration):
//   GATEWAY_PORT (default 5030) — the unified WS listener.
//   GATEWAY_MODE=public         — per-room VN, public bind, no forwards
//                                 (same meaning as the three legacy trees).
// TLS (STM32 path, additive WSS listener, unchanged semantics):
//   TLS_PORT / TLS_CERT / TLS_KEY env, or --tls-port/--tls-cert/--tls-key.

import (
	"flag"
	"net"
	"os"
	"strings"
)

const defaultPort = "5030"

func gatewayPort() string {
	if p := os.Getenv("GATEWAY_PORT"); p != "" {
		return p
	}
	return defaultPort
}

func isPublicMode() bool {
	return os.Getenv("GATEWAY_MODE") == "public"
}

// Session rooms whose name starts with this prefix (the sbc-emu native and
// browser bridges: `sbc-<pid>-<nonce>`, `sbc-rp4b-…`) are ISOLATED rooms
// even in local mode: each gets its own gVisor VN and its own DHCP pool
// (see main.go room creation and useRoomDHCPPool in dhcp.go). Sharing the
// global VN across rooms would put every local-mode room on one L2
// segment inside gVisor — guests in different rooms could ARP and ping
// each other, which the sbc-emu bridge (untrusted Linux guests with real
// internet egress) must not allow. Other boards' rooms are unchanged.
const isolatedSessionPrefix = "sbc-"

func isIsolatedSession(sessionID string) bool {
	return strings.HasPrefix(sessionID, isolatedSessionPrefix)
}

// useRoomDHCPPool reports whether DHCP should lease from the room's own
// pool (public mode, or an isolated sbc- room) instead of the shared pool.
func useRoomDHCPPool(room *Room) bool {
	return isPublicMode() || (room != nil && room.Isolated)
}

// isolatedPoolStart is the first pool-offer octet for the seq-th isolated
// sbc- room (roomsMutex-serialised sequence in main.go): stride 16 gives
// concurrent isolated guests distinct lease addresses (.2, .18, .34, …,
// wrapping after 15 rooms) while each room keeps its own VN/segment.
func isolatedPoolStart(seq int) byte {
	if seq < 0 {
		seq = 0
	}
	return byte(2 + 16*(seq%15))
}

// isSbcIsolatedRoom reports whether room is an isolated sbc- session room
// (own VN, own DHCP pool, own IPv6 prefix) regardless of gateway mode.
func isSbcIsolatedRoom(room *Room) bool {
	return room != nil && room.Isolated && isIsolatedSession(room.SessionId)
}

// sbcV6Prefix allocates the per-session ULA /64 for the seq-th isolated
// sbc- room: fd00:10::/64, fd00:11::/64, … (byte 3 = 0x10+seq, wrapping
// after 240 rooms). Distinct from the ESP32 realm (fd00::/64) and the
// Pico realm (fd00:4::/64); the gateway sits at prefix::1. The prefix
// lives and dies with the room (released on disconnect, see room.go).
func sbcV6Prefix(seq int) net.IP {
	if seq < 0 {
		seq = 0
	}
	p := make([]byte, 16)
	p[0] = 0xFD
	p[3] = byte(0x10 + (seq % 240))
	return net.IP(p)
}

var (
	tlsPortFlag string
	tlsCertFlag string
	tlsKeyFlag  string
)

func parseFlags() {
	flag.StringVar(&tlsPortFlag, "tls-port", "", "also serve HTTPS/WSS on this port (e.g. 5031)")
	flag.StringVar(&tlsCertFlag, "tls-cert", "", "TLS certificate file (PEM) for the WSS listener")
	flag.StringVar(&tlsKeyFlag, "tls-key", "", "TLS private key file (PEM) for the WSS listener")
	flag.Parse()
}

func tlsConfig() (port, cert, key string) {
	port, cert, key = os.Getenv("TLS_PORT"), os.Getenv("TLS_CERT"), os.Getenv("TLS_KEY")
	if tlsPortFlag != "" {
		port = tlsPortFlag
	}
	if tlsCertFlag != "" {
		cert = tlsCertFlag
	}
	if tlsKeyFlag != "" {
		key = tlsKeyFlag
	}
	return port, cert, key
}
