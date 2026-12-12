# OpenHW Unified Gateway (`openhw-gw`)

`openhw-unified-gateway` is a single standalone Go binary that provides **virtual networking, BLE HCI bridging, Thread/802.15.4, IPv6/NAT64, ESP-NOW, and optional TAP host-bridging** for all OpenHW Studio emulator boards (**ESP32 / ESP32-C3 / ESP32-S3**, **Raspberry Pi Pico W / Pico 2 W**, and **STM32F4**) at the same time.

---

## 1. Quick Start

### Option A: Download Prebuilt Binary (Linux, macOS, Windows)

Download the latest release binary for your OS/architecture from the **GitHub Releases** page:

| Platform | Binary | Archive |
|---|---|---|
| Linux (x86_64) | `openhw-gw-linux-amd64` | `openhw-gw-linux-amd64.tar.gz` |
| Linux (ARM64) | `openhw-gw-linux-arm64` | `openhw-gw-linux-arm64.tar.gz` |
| macOS (Intel) | `openhw-gw-darwin-amd64` | `openhw-gw-darwin-amd64.tar.gz` |
| macOS (Apple Silicon) | `openhw-gw-darwin-arm64` | `openhw-gw-darwin-arm64.tar.gz` |
| Windows (x86_64) | `openhw-gw-windows-amd64.exe` | `openhw-gw-windows-amd64.zip` |
| Windows (ARM64) | `openhw-gw-windows-arm64.exe` | `openhw-gw-windows-arm64.zip` |

#### Linux / macOS
```bash
tar -xzf openhw-gw-linux-amd64.tar.gz
chmod +x openhw-gw-linux-amd64
./openhw-gw-linux-amd64
```
*(On macOS, if Gatekeeper blocks an unsigned binary, run `xattr -d com.apple.quarantine ./openhw-gw-darwin-*` once.)*

#### Windows (PowerShell)
```powershell
Expand-Archive openhw-gw-windows-amd64.zip -DestinationPath .
.\openhw-gw-windows-amd64.exe
```

### Option B: Build from Source

Requires **Go 1.23+**:

```bash
git clone https://github.com/OpenHW-Studio/openhw-studio-gateway.git
cd openhw-studio-gateway
go build -o openhw-gw .
./openhw-gw
```

By default, the gateway listens on **`127.0.0.1:5030`**.

---

## 2. Endpoints & Connecting Emulators

All boards connect to the same gateway instance:

| Protocol / Route | Default URL | Description |
|---|---|---|
| Wi-Fi / Ethernet L2 Hub | `ws://127.0.0.1:5030/api/network-gateway` | Shared L2 Ethernet/Wi-Fi rooms (`?sessionId=<room>`), DHCP, DNS, TCP/UDP port forwards, gVisor virtual network, ESP-NOW, IPv6/NAT64 |
| BLE HCI Bridge | `ws://127.0.0.1:5030/api/ble-gateway` | Relays H4 HCI packets to/from an external host Bumble controller (`127.0.0.1:9544`) |
| Thread (802.15.4) | `ws://127.0.0.1:5030/api/thread-gateway` | Shared virtual Thread radio room |
| CAN (TWAI) | `ws://127.0.0.1:5030/api/can-gateway?sessionId=<room>` | Dumb room broadcast of CAN frames (emulator↔emulator), optionally bridged to a host SocketCAN interface (`CAN_IFACE`). Wire per binary message: `[ctrl u8][id u32 LE][flags u8][len u8][data]`; flags `1`=EXT, `2`=RTR, `4`=FD, `8`=BRS |
| RADIUS (enterprise Wi-Fi) | `ws://127.0.0.1:5030/api/radius-gateway?sessionId=<room>&secret=<shared>` | Speaks RADIUS upstream for the engine's EAP pass-through. Frontend→gateway: one raw EAP packet per binary message. Gateway→frontend: raw EAP packets (Access-Challenge relayed verbatim; on Access-Accept the EAP if present, else a synthesized EAP-Success), then a key frame `0x01‖PMK(32)` or `0x01‖MSK(64)` |

### Connecting from OpenHW Studio & CLIs
- **OpenHW Studio Web UI:** Set the gateway URL to `ws://127.0.0.1:5030/api/network-gateway` (or `GATEWAY_PORT=5099` if running on port `5099` alongside another service).
- **ESP32 emulator:** `ws://127.0.0.1:5030/api/network-gateway`
- **STM32F4 (`cli.mjs`):** `--gw-url ws://127.0.0.1:5030/api/network-gateway`
- **Pico / RP2350 (`cli.js`):** `--gateway ws://127.0.0.1:5030/api/network-gateway`

---

## 3. Configuration (Environment Variables & CLI Flags)

| Variable / Flag | Default | Description |
|---|---|---|
| `GATEWAY_PORT` | `5030` | HTTP/WebSocket listen port (e.g. `GATEWAY_PORT=5099 ./openhw-gw`) |
| `GATEWAY_MODE` | `local` | Set `GATEWAY_MODE=public` for public bind (`0.0.0.0`), per-room isolated virtual networks, and disabled host port forwards |
| `TLS_PORT` / `--tls-port` | *(off)* | Optional additive HTTPS/WSS port (e.g. `5031`) |
| `TLS_CERT` / `--tls-cert` | *(empty)* | Path to PEM TLS certificate for the WSS listener |
| `TLS_KEY` / `--tls-key` | *(empty)* | Path to PEM TLS private key for the WSS listener |
| `CAN_IFACE` | *(unset: room-only)* | Linux SocketCAN interface to bridge CAN rooms to (e.g. `vcan0`); a missing interface logs a warning and the gateway continues room-only. CAN FD is enabled where the kernel accepts `CAN_RAW_FD_FRAMES`, otherwise FD frames are dropped with a log |
| `CAN_LOG` | *(off)* | Set `CAN_LOG=1` to log CAN frames in candump notation (e.g. `vcan0 7DF [8] 02 01 0C ...`) |
| `RADIUS_ADDR` | `127.0.0.1:1812` | Upstream RADIUS server for `/api/radius-gateway` |
| `RADIUS_SECRET` | *(see below)* | Shared secret for the RADIUS server; the `?secret=` query value on `/api/radius-gateway` overrides it, and the local-development default `testingsecret` applies (with a warning) when neither is set |

### Example: Running with Custom Port & TLS
```bash
GATEWAY_PORT=5099 ./openhw-gw --tls-port 5100 --tls-cert cert.pem --tls-key key.pem
```

### Isolated sbc-emu rooms (`sbc-…` sessions)

Sessions whose `sessionId` starts with `sbc-` (the sbc-emu native
`--net gateway` bridge and browser runners) are **isolated rooms** even
in local mode: each gets its own gVisor VN and its own DHCP pool slot
(first leases stride by 16 per room: 192.168.4.2, .18, .34, …, wrapping
after 15 rooms), and no host `PORT_FORWARD` listeners are created for
them. This matters because the shared local-mode VN would otherwise put
every room on one L2 segment inside gVisor — guests in different rooms
could ARP and ping each other. Egress policy is the usual one (outbound
TCP/UDP/ICMP via gVisor NAT, DNS at 192.168.4.1); there is no inbound
exposure by default. DHCP leases are released (and logged) when the
owning client disconnects. Guest frames over 16 KiB are dropped.
Each isolated room also gets a per-session IPv6 realm: an
`fd00:1x::/64` ULA prefix (stride per room, gateway at `::1`,
link-local `fe80::1`), advertised by RAs with an RDNSS option pointing
at that room's ULA — the DNS64 resolver for the room. DNS64 synthesizes
`64:ff9b::/96` AAAA answers from A records and the NAT64 engine
translates TCP/UDP/ICMPv6 echo to WKP destinations out to the host
IPv4 network, exactly as for Pico rooms but addressed from the room's
own prefix. The prefix is released with the room. IPv6 destinations
outside the WKP and the room prefix (native global IPv6) are not
routed — there is no v6 upstream in the gVisor VN; WKP-via-NAT64 is
the v6 egress path.

### TAP Bridge Mode (Optional)
- **Linux:** Requires `CAP_NET_ADMIN` or `sudo` to create a TAP interface.
- **Windows:** Requires the OpenVPN TAP-Windows6 driver.

---

## 4. Supported Features

| Feature | ESP32 | STM32F4 | Pico / RP2350 |
|---|---|---|---|
| L2 hub rooms + gVisor virtual net + DHCP + TCP forward | Yes | Yes | Yes |
| UDP forward (CoAP-style `:5683`) | Yes | Yes | Yes |
| ARP fast-reply for `.4.1` | Yes | Yes | Yes |
| Virtual Soft-AP stations (`vsta.go`) | Yes | Yes | Yes |
| Handcrafted IPv6 (`fd00::1` SLAAC/echo) | Yes | Yes | Yes |
| ESP-NOW hub broadcast | Yes | Yes | Yes |
| NDP/ICMPv6 (`fe80::1`, `fd00:4::1` + RDNSS) | Yes | Yes | Yes |
| NAT64 / DNS64 (`64:ff9b::/96`) | Yes | Yes | Yes |
| Additive TLS/WSS listener (`--tls-port`) | Yes | Yes | Yes |
| BLE HCI `/api/ble-gateway` (probing `:9544`) | Yes | Yes | Yes |
| Thread `/api/thread-gateway` | Yes | Yes | Yes |
| CAN `/api/can-gateway` rooms | Yes | Yes | Yes |
| SocketCAN bridge (`CAN_IFACE`, Linux) | Yes | Yes | Yes |
| Enterprise Wi-Fi RADIUS `/api/radius-gateway` | Yes | Yes | Yes |
| TAP bridge mode (`bridge.go`) | Yes | Yes | Yes |

---

## 5. Architecture Overview

- `main.go`, `flags.go`: HTTP/WSS server, route registration, and CLI/env config.
- `room.go`, `hub.go`, `dhcp.go`: Per-session L2 Ethernet/Wi-Fi hub rooms, gVisor `virtualnetwork`, DHCP server, TCP/UDP port forwarding, and `RESET` control.
- `vsta.go`: Virtual Soft-AP station simulation.
- `ipv6.go`, `icmpv6.go`, `nat64.go`, `dnsdebug.go`: Dual-realm IPv6 (ESP32 `fd00::1` + Pico `fe80::1`/`fd00:4::1`), NDP/RDNSS, and NAT64/DNS64 (`64:ff9b::/96`).
- `ble_thread.go`: `/api/ble-gateway` (pre-dial probe on `127.0.0.1:9544` before spawning Bumble controller) and `/api/thread-gateway`.
- `can.go`, `can_linux.go`, `can_other.go`: `/api/can-gateway` CAN rooms (wire codec, candump logging), the Linux SocketCAN bridge (`CAN_IFACE`), and its non-Linux stub.
- `radius.go`: `/api/radius-gateway`, the RADIUS client (RFC 2865/2869/2548) that proxies the engine's enterprise EAP pass-through and delivers PMK/MSK.
- `bridge.go`: Host TAP interface bridging.

---

## 6. Testing & Releasing

### Local Tests
```bash
go vet ./...
go test ./...
```

### Creating a Release (Linux, macOS, Windows Binaries)
Push a semver tag (`v*`) to trigger [.github/workflows/release.yml](.github/workflows/release.yml), which runs `go vet` + `go test`, cross-compiles all 6 platform binaries, generates `checksums.txt`, and publishes a GitHub Release:

```bash
git tag v1.0.0
git push origin v1.0.0
```

You can also trigger a release manually from **Actions → Release Unified Gateway Binaries → Run workflow** on GitHub.
