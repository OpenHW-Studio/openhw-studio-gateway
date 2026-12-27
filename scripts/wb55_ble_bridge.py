#!/usr/bin/env python3
"""Virtual Bumble & real-device H4 bridge for openhw-unified-gateway.

Modes:
  1. bumble-room: Joins ws://127.0.0.1:5030/api/ble-gateway?sessionId=<room>
                  as a virtual Bumble LocalLink peer that broadcasts real H4
                  LE Advertising Reports and answers HCI/ATT frames.
  2. bumble-tcp:  Listens on TCP 127.0.0.1:9544 so openhw-unified-gateway's
                  /api/ble-gateway (real/controller mode) proxies raw H4 frames
                  straight to a virtual Bumble LocalLink controller.
  3. real:        Bridges TCP 127.0.0.1:9544 to a real Bluetooth adapter via
                  Bumble (e.g. hci-socket:0 or usb:0). Requires adapter access.
  4. bluez-room:  Unprivileged real-device scanner via BlueZ `bluetoothctl`.
                  Publishes real nearby BLE devices as H4 LE Advertising Reports
                  into ws://127.0.0.1:5030/api/ble-gateway?sessionId=<room>.
"""
import argparse
import asyncio
import re
import sys

from bumble.controller import Controller
from bumble.device import Device
from bumble.link import LocalLink
from bumble.transport import open_transport


def build_adv_report(mac_be: bytes, name: str, rssi: int = -52) -> bytes:
    """Build an H4 LE Advertising Report (0x04 0x3E) packet."""
    name_bytes = name.encode("utf-8")[:20]
    adv_data = bytes([2, 0x01, 0x06, len(name_bytes) + 1, 0x09]) + name_bytes
    mac_le = mac_be[::-1]
    param_len = 1 + 1 + 1 + 1 + 6 + 1 + len(adv_data) + 1
    return (
        bytes([0x04, 0x3E, param_len, 0x02, 0x01, 0x00, 0x00])
        + mac_le
        + bytes([len(adv_data)])
        + adv_data
        + bytes([rssi & 0xFF])
    )


async def run_bumble_room(gw_url: str, room: str, peer_name: str, peer_mac: str) -> None:
    import websockets

    mac_be = bytes.fromhex(peer_mac.replace(":", "").replace("-", ""))
    link = LocalLink()
    ctrl = Controller("openhw-bumble-peer", link=link)
    dev = Device.with_hci(peer_name, f"{peer_mac}/P", ctrl, ctrl)
    await dev.power_on()

    url = f"{gw_url.rstrip('/')}?sessionId={room}"
    print(f"[wb55_ble_bridge] bumble-room connecting to {url} as {peer_name} ({peer_mac})", flush=True)
    async with websockets.connect(url) as ws:
        print("[wb55_ble_bridge] bumble-room connected", flush=True)
        # Immediately announce presence over H4 LE Advertising Report
        adv = build_adv_report(mac_be, peer_name, -52)
        await ws.send(adv)

        async def adv_loop() -> None:
            while True:
                await asyncio.sleep(1.0)
                await ws.send(adv)

        adv_task = asyncio.create_task(adv_loop())
        try:
            async for msg in ws:
                if not isinstance(msg, (bytes, bytearray)) or len(msg) < 3:
                    continue
                pkt_type = msg[0]
                if pkt_type == 0x01 and len(msg) >= 4:
                    opcode = msg[1] | (msg[2] << 8)
                    if opcode == 0x0C03:  # HCI_RESET
                        await ws.send(bytes([0x04, 0x0E, 0x04, 0x01, 0x03, 0x0C, 0x00]))
                    elif opcode == 0x1009:  # HCI_READ_BD_ADDR
                        await ws.send(bytes([0x04, 0x0E, 0x0A, 0x01, 0x09, 0x10, 0x00]) + mac_be[::-1])
                    elif opcode == 0x200C:  # HCI_LE_SET_SCAN_ENABLE
                        await ws.send(bytes([0x04, 0x0E, 0x04, 0x01, 0x0C, 0x20, 0x00]))
                        await ws.send(adv)
                    else:
                        await ws.send(bytes([0x04, 0x0E, 0x04, 0x01, msg[1], msg[2], 0x00]))
                elif pkt_type == 0x02:  # ACL echo proof for Bumble link
                    await ws.send(bytes(msg))
                elif pkt_type == 0x04 and msg[1] == 0x3E:
                    print(f"[wb55_ble_bridge] bumble-room received ADV report ({len(msg)} bytes)", flush=True)
        finally:
            adv_task.cancel()
            await dev.power_off()


async def run_bumble_tcp(host: str, port: int, peer_mac: str) -> None:
    mac_be = bytes.fromhex(peer_mac.replace(":", "").replace("-", ""))
    link = LocalLink()
    _ctrl = Controller("openhw-bumble-tcp", link=link)

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        print("[wb55_ble_bridge] bumble-tcp client connected", flush=True)
        try:
            while True:
                pkt_type_b = await reader.readexactly(1)
                pkt_type = pkt_type_b[0]
                if pkt_type == 0x01:
                    hdr = await reader.readexactly(3)
                    opcode = hdr[0] | (hdr[1] << 8)
                    plen = hdr[2]
                    if plen:
                        await reader.readexactly(plen)
                    if opcode == 0x1009:  # HCI_READ_BD_ADDR
                        writer.write(bytes([0x04, 0x0E, 0x0A, 0x01, 0x09, 0x10, 0x00]) + mac_be[::-1])
                    elif opcode == 0x1001:  # HCI_READ_LOCAL_VERSION
                        writer.write(bytes([0x04, 0x0E, 0x0C, 0x01, 0x01, 0x10, 0x00, 0x09, 0x01, 0x00, 0x09, 0x30, 0x00, 0x01, 0x00]))
                    else:
                        writer.write(bytes([0x04, 0x0E, 0x04, 0x01, hdr[0], hdr[1], 0x00]))
                    await writer.drain()
                elif pkt_type == 0x02:
                    hdr = await reader.readexactly(4)
                    dlen = hdr[2] | (hdr[3] << 8)
                    payload = await reader.readexactly(dlen) if dlen else b""
                    writer.write(bytes([0x02]) + hdr + payload)
                    await writer.drain()
                else:
                    break
        except asyncio.IncompleteReadError:
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(handle_client, host, port)
    print(f"[wb55_ble_bridge] bumble-tcp listening on {host}:{port}", flush=True)
    async with server:
        await server.serve_forever()


async def run_real(host: str, port: int, transport_spec: str) -> None:
    print(f"[wb55_ble_bridge] opening real BT transport {transport_spec}", flush=True)
    async with await open_transport(transport_spec) as (hci_source, hci_sink):
        async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            def on_packet(pkt: bytes) -> None:
                writer.write(pkt)
            hci_source.set_packet_sink(type("Sink", (), {"on_packet": staticmethod(on_packet)})())
            try:
                while True:
                    data = await reader.read(4096)
                    if not data:
                        break
                    hci_sink.on_packet(data)
            finally:
                writer.close()

        server = await asyncio.start_server(handle_client, host, port)
        print(f"[wb55_ble_bridge] real HCI bridge listening on {host}:{port} -> {transport_spec}", flush=True)
        async with server:
            await server.serve_forever()


async def run_bluez_room(gw_url: str, room: str, scan_secs: int) -> None:
    """Unprivileged BlueZ scan -> broadcast real nearby BLE devices as H4 ADV reports."""
    import websockets

    ansi_re = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
    dev_re = re.compile(r"\[(?:NEW|CHG)\]\s+Device\s+([0-9A-Fa-f:]{17})\s+(.*)")
    seen: dict[str, str] = {}

    url = f"{gw_url.rstrip('/')}?sessionId={room}"
    print(f"[wb55_ble_bridge] bluez-room connecting to {url} (scan {scan_secs}s)", flush=True)
    async with websockets.connect(url) as ws:
        proc = await asyncio.create_subprocess_exec(
            "bluetoothctl", "--timeout", str(max(2, scan_secs)), "scan", "on",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        assert proc.stdout is not None
        while True:
            raw = await proc.stdout.readline()
            if not raw:
                break
            line = ansi_re.sub("", raw.decode("utf-8", errors="ignore")).strip()
            m = dev_re.search(line)
            if not m:
                continue
            mac_str, name = m.group(1).upper(), m.group(2).strip()
            if name.startswith("RSSI:") or name.startswith("TxPower:") or name.startswith("ManufacturerData"):
                continue
            if seen.get(mac_str) == name:
                continue
            seen[mac_str] = name
            mac_be = bytes.fromhex(mac_str.replace(":", ""))
            adv = build_adv_report(mac_be, name or mac_str, -60)
            await ws.send(adv)
            print(f"[wb55_ble_bridge] bluez-room adv {mac_str} ({name})", flush=True)
        await proc.wait()
        print(f"[wb55_ble_bridge] bluez-room done ({len(seen)} real devices)", flush=True)


def main() -> int:
    p = argparse.ArgumentParser(description="OpenHW WB55 BLE Bridge (Bumble room, Bumble TCP, real HCI, BlueZ room)")
    p.add_argument("--mode", choices=["bumble-room", "bumble-tcp", "real", "bluez-room"], default="bumble-room")
    p.add_argument("--gw-url", default="ws://127.0.0.1:5030/api/ble-gateway")
    p.add_argument("--room", default="stm32wb55-ble")
    p.add_argument("--name", default="OpenHW-Bumble")
    p.add_argument("--mac", default="C0:FF:EE:11:22:33")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=9544)
    p.add_argument("--transport", default="hci-socket:0")
    p.add_argument("--scan-secs", type=int, default=5)
    args = p.parse_args()

    try:
        if args.mode == "bumble-room":
            asyncio.run(run_bumble_room(args.gw_url, args.room, args.name, args.mac))
        elif args.mode == "bumble-tcp":
            asyncio.run(run_bumble_tcp(args.host, args.port, args.mac))
        elif args.mode == "bluez-room":
            asyncio.run(run_bluez_room(args.gw_url, args.room, args.scan_secs))
        else:
            asyncio.run(run_real(args.host, args.port, args.transport))
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        print(f"[wb55_ble_bridge] ERROR: {exc}", file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
