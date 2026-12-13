# What the Unified Gateway Provides

This page lists the gateway's guest-facing surfaces and their status per
board family. Install/build: see [README.md](README.md). The sbc-emu
bridge design is documented in the sbc-emu repo (`docs/gateway-bridge.md`).

## Support matrix

✅ works &nbsp;·&nbsp; ⏳ on the chip, not emulated yet &nbsp;·&nbsp; — not on this chip

| | ESP32 family | Pico W / RP2350 | STM32F4 | sbc-emu Pi guests |
|---|:---:|:---:|:---:|:---:|
| **Virtual network** | | | | |
| L2 hub rooms (`?sessionId=`) | ✅ | ✅ | ✅ | ✅ |
| DHCPv4 leases (192.168.4.0/24) | ✅ | ✅ | ✅ | ✅ |
| DNS resolver at gateway (.1) | ✅ | ✅ | ✅ | ✅ |
| TCP/UDP egress NAT (gVisor VN) | ✅ | ✅ | ✅ | ✅ |
| ICMP echo through NAT | ✅ | ✅ | pinch | ✅ |
| Host port forwards (local mode) | ✅ | ✅ | ✅ | — (isolated rooms: none, by design) |
| **IPv6** | | | | |
| SLAAC RA (board realm) | ✅ fd00::/64 | ✅ fd00:4::/64 | ✅ | ✅ per-session fd00:1x::/64 |
| NDP NA / echo to gateway | ✅ | ✅ | ✅ | ✅ (room ULA + fe80::1) |
| RDNSS in RA | — | ✅ | — | ✅ (room ULA) |
| DNS64 synthesis (64:ff9b::/96) | — | ✅ | — | ✅ (room ULA resolver) |
| NAT64 TCP/UDP/ICMP → IPv4 | — | ✅ | — | ✅ |
| Native global IPv6 egress | — | — | — | — (no v6 upstream in VN) |
| **Other bridges** | | | | |
| BLE HCI (`/api/ble-gateway`) | ✅ | ✅ | ✅ | — |
| Thread (`/api/thread-gateway`) | ✅ | ✅ | ✅ | — |
| CAN rooms + SocketCAN (`CAN_IFACE`) | ✅ | ✅ | ✅ | — |
| RADIUS enterprise Wi-Fi | ✅ | ✅ | ✅ | — |
| TAP host bridge mode | ✅ | ✅ | ✅ | — |
| TLS/WSS listener (`--tls-port`) | ✅ | ✅ | ✅ | ✅ (same mux) |

## Rooms and isolation

- **Local mode (default)**: one shared gVisor VN for all rooms; rooms
  are separate WebSocket broadcast domains, but the shared VN puts
  guests on one L2 segment *inside* gVisor (verified: cross-room
  ping succeeded) — hence the sbc- exception below.
- **Isolated `sbc-` rooms** (`sessionId` prefix `sbc-`, used by the
  sbc-emu native/browser bridges even in local mode): own gVisor VN,
  own DHCP pool slot (first leases stride 16: .2/.18/.34…, wrapping
  after 15 rooms), own IPv6 prefix `fd00:1x::/64` stride per room
  (wrapping after 240), no host port-forward listeners. Cross-session
  ARP/ping (v4 and v6) verified unreachable in both directions.
- **Public mode** (`GATEWAY_MODE=public`): per-room VN for everyone,
  public bind, pool per room starting at .2.

## Lease lifecycle

- DHCP leases are keyed by guest MAC (shared pool in local mode,
  room pool in isolated/public mode) and **released on disconnect**
  (logged: `[DHCP] Lease released on disconnect: …`); the IPv6 prefix
  is released with the room (`[IPv6] Released per-session prefix …`).
  A reconnecting guest is leased afresh (next pool slot).
- Per-client DHCP rate limit: 20 lease attempts / 10 s per WebSocket
  client (excess dropped silently, logged once per window) — bounds
  pool burn from MAC churn on one connection.
- Guest WebSocket frames are capped at the socket read limit
  (16384 B); oversize frames close the client (memory-DoS guard).
  Post-snooper Ethernet frames over the 1514 B max for the advertised
  1500 MTU are dropped at hub ingress (log + counter, sender stays
  connected) instead of being fed to the VN pipe or broadcast to peers;
  ESP-NOW and vsta/EPWF raw-medium paths are exempt (see hub.go).
- UDP forwards are keyed by (scope, board IP): shared-pool guests get
  one listener per IP as before, each isolated sbc- room gets its own
  listener/port bound to its own VN — the same IP leased in both pools
  no longer cross-targets host datagrams (see dhcp.go).
- Gateway RSS measured ~19 MB idle, ~24–36 MB under dual-guest /
  download load; forward listeners are closed on lease release (no
  per-lease goroutine/port retention).

## DNS / DNS64 / NAT64

- DHCP advertises DNS `192.168.4.1` (gVisor VN resolver → host
  resolver) + `8.8.8.8` fallback.
- DNS64 lives at each realm's ULA (`fd00:4::1` Pico, `fd00:1x::1`
  per sbc- room): AAAA passthrough when real AAAA exists, otherwise
  synthesized `64:ff9b::/96` AAAA from A answers (TTL clamped 600 s).
  Upstream answers always carry the **guest's TXID** back
  (`out.Id = req.Id`); upstream servers from `/etc/resolv.conf` are
  normalized to host:port (bare-IP stub resolvers otherwise fail
  instantly with "missing port").
- NAT64 translates TCP/UDP/ICMPv6-echo to WKP destinations to host
  IPv4 (kernel sockets / unprivileged ping sockets, no root).
  Non-WKP global destinations are not routed (no v6 upstream).

## Egress policy (as built)

Outbound only for isolated rooms: guests can reach the internet via
gVisor NAT (v4) and NAT64 (v6 WKP); DNS goes to the gateway resolver.
No inbound port exposure for `sbc-` rooms (no `PORT_FORWARD`
listeners, per-room VN). The WebSocket listener itself trusts any
Origin (local-dev gateway model, same for all board families); the
sessionId is the room credential — sbc- bridges now mint 96–128 bit
random session IDs (native `gateway_bridge.rs`, frontend runner).

## Known limitations / remaining work

- Session IDs are bearer identifiers in the existing board protocol:
  anyone who learns a live room's sessionId can join that segment.
  Mitigated for sbc- bridges by high-entropy IDs; a per-room token
  would be a cross-board protocol change.
- NAT64 ICMP echo: second echo of a 2-ping burst was lost in two
  native runs (first reply ~80–100 ms). TCP/UDP NAT64 unaffected in tests.
- DHCP pool exhaustion via many simultaneous connections (distinct
  clients, each under the per-client rate limit) remains possible;
  pool slots recycle on wrap and release on disconnect.
- Native global IPv6 egress does not exist (no v6 upstream); WKP is
  the only v6 internet path.

## Build and test pointers

```sh
go vet ./... && go test ./...   # hub/DHCP/AP-yield, ICMPv6, NAT64/DNS64, sbc- isolation+lease, oversize cap, DHCP rate limit
GATEWAY_PORT=5109 ./openhw-gw   # test instance on alt ports
```

## Version info

- Branch `test/sbc-internet` (local; see git log). Default listen
  `127.0.0.1:5030` (`GATEWAY_PORT` overrides).
