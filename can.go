package main

// CAN gateway: /api/can-gateway?sessionId=<room>
//
// Two paths share one wire format, per WebSocket binary message:
//
//	[ctrl u8][id u32 LE][flags u8][len u8][data len bytes]
//
// flags: 1 = EXT (29-bit id), 2 = RTR, 4 = FD, 8 = BRS — the same bits the
// esp32sim worker carries as {ext,rtr,fd,brs} booleans (docs/wasm.md
// "CAN frames (ESP32 TWAI)"). ctrl is the emulator TWAI controller index;
// it is only meaningful emulator<->emulator. The SocketCAN bridge is a
// single interface, so frames arriving from SocketCAN carry ctrl 0 and
// frames going to SocketCAN drop ctrl.
//
//  1. Room path (thread-room pattern): a frame is rebroadcast verbatim to
//     every other client in the room — emulator<->emulator pumping.
//  2. SocketCAN path (Linux only, when CAN_IFACE is set): room frames are
//     also written to the interface as struct can_frame / canfd_frame,
//     and frames read from the interface are rebroadcast into every live
//     CAN room. CAN_RAW_FD_FRAMES is enabled where the kernel accepts it;
//     FD frames are dropped (with a log) when it does not. A missing
//     interface logs a warning and the gateway continues room-only.

import (
	"encoding/binary"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/gorilla/websocket"
)

const (
	canFlagExt uint8 = 1 << 0
	canFlagRTR uint8 = 1 << 1
	canFlagFD  uint8 = 1 << 2
	canFlagBRS uint8 = 1 << 3

	canFlagMaskKnown uint8 = canFlagExt | canFlagRTR | canFlagFD | canFlagBRS

	canMaxClassicLen = 8
	canMaxFDLen      = 64
	canWireHeaderLen = 1 + 4 + 1 + 1 // ctrl, id, flags, len

	canStdIDMax = 0x7FF
	canExtIDMax = 0x1FFFFFFF
)

// SocketCAN constants (linux/can.h, linux/can/raw.h). Kept as plain values
// so the translation code is platform-independent; the Linux socket code
// in can_linux.go uses the same numbers via golang.org/x/sys/unix.
const (
	socketCANErrFlag uint32 = 0x20000000 // CAN_ERR_FLAG
	socketCANEFFFlag uint32 = 0x80000000 // CAN_EFF_FLAG
	socketCANRTRFlag uint32 = 0x40000000 // CAN_RTR_FLAG
	socketCANFDMask         = 0x1FFFFFFF // CAN_EFF_MASK

	canFDFlagBRS uint8 = 0x01 // CANFD_BRS
	canFDFlagFDF uint8 = 0x04 // CANFD_FDF

	socketCANFrameLen    = 16 // sizeof(struct can_frame)
	socketCANFdFrameLen  = 72 // sizeof(struct canfd_frame)
	socketCANFrameHdrLen = 8  // can_id+len(+flags)+padding before data
)

type canFrame struct {
	Ctrl  uint8
	ID    uint32
	Flags uint8
	// Len is the CAN DLC/requested length carried in the wire len byte. For
	// data frames it is len(Data); for RTR frames it is the requested length
	// and Data is empty (the frontend/engine wire format puts no payload
	// bytes after an RTR header).
	Len  int
	Data []byte
}

func (f canFrame) ext() bool { return f.Flags&canFlagExt != 0 }
func (f canFrame) rtr() bool { return f.Flags&canFlagRTR != 0 }
func (f canFrame) fd() bool  { return f.Flags&canFlagFD != 0 }
func (f canFrame) brs() bool { return f.Flags&canFlagBRS != 0 }

func canIDInRange(id uint32, ext bool) bool {
	if ext {
		return id <= canExtIDMax
	}
	return id <= canStdIDMax
}

// encodeCANFrame renders the frontend<->gateway wire format. The len byte
// is f.Len (falling back to len(f.Data) when Len is unset); for RTR frames
// no payload bytes follow the header and the len byte is the requested
// length, matching parseCanWireFrame/buildCanWireFrame in the frontend.
func encodeCANFrame(f canFrame) ([]byte, error) {
	if f.Flags&^canFlagMaskKnown != 0 {
		return nil, fmt.Errorf("can: unknown flag bits 0x%02x", f.Flags&^canFlagMaskKnown)
	}
	length := f.Len
	if length == 0 {
		length = len(f.Data)
	}
	if length > canMaxFDLen {
		return nil, fmt.Errorf("can: data length %d exceeds CAN FD maximum %d", length, canMaxFDLen)
	}
	if !f.fd() && length > canMaxClassicLen {
		return nil, fmt.Errorf("can: classic data length %d exceeds %d (set FD flag?)", length, canMaxClassicLen)
	}
	if !canIDInRange(f.ID, f.ext()) {
		return nil, fmt.Errorf("can: id 0x%x out of range for %s frame", f.ID, map[bool]string{true: "extended", false: "standard"}[f.ext()])
	}
	payload := f.Data
	if f.rtr() {
		payload = nil
	} else if len(payload) != length {
		return nil, fmt.Errorf("can: data length %d does not match frame length %d", len(payload), length)
	}
	out := make([]byte, canWireHeaderLen+len(payload))
	out[0] = f.Ctrl
	binary.LittleEndian.PutUint32(out[1:5], f.ID)
	out[5] = f.Flags
	out[6] = uint8(length)
	copy(out[canWireHeaderLen:], payload)
	return out, nil
}

// decodeCANFrame parses and strictly validates one wire message. For data
// frames the len byte must match the payload bytes present, and classic
// frames must not claim more than 8 bytes. For RTR frames no payload bytes
// follow the header: the len byte alone is the requested length (frontend
// parseCanWireFrame/buildCanWireFrame semantics).
func decodeCANFrame(msg []byte) (canFrame, error) {
	if len(msg) < canWireHeaderLen {
		return canFrame{}, fmt.Errorf("can: truncated frame: %d bytes, need at least %d", len(msg), canWireHeaderLen)
	}
	f := canFrame{
		Ctrl:  msg[0],
		ID:    binary.LittleEndian.Uint32(msg[1:5]),
		Flags: msg[5],
	}
	length := int(msg[6])
	f.Len = length
	if f.Flags&^canFlagMaskKnown != 0 {
		return canFrame{}, fmt.Errorf("can: unknown flag bits 0x%02x", f.Flags&^canFlagMaskKnown)
	}
	if length > canMaxFDLen {
		return canFrame{}, fmt.Errorf("can: data length %d exceeds CAN FD maximum %d", length, canMaxFDLen)
	}
	if !f.fd() && length > canMaxClassicLen {
		return canFrame{}, fmt.Errorf("can: classic frame data length %d exceeds %d (FD flag clear)", length, canMaxClassicLen)
	}
	present := length
	if f.rtr() {
		present = 0
	}
	if len(msg)-canWireHeaderLen != present {
		return canFrame{}, fmt.Errorf("can: len byte %d does not match %d payload bytes present", length, len(msg)-canWireHeaderLen)
	}
	if !canIDInRange(f.ID, f.ext()) {
		return canFrame{}, fmt.Errorf("can: id 0x%x out of range for %s frame", f.ID, map[bool]string{true: "extended", false: "standard"}[f.ext()])
	}
	if !f.rtr() {
		f.Data = append([]byte(nil), msg[canWireHeaderLen:]...)
	}
	return f, nil
}

// formatCandump renders a frame in candump notation, e.g.
// "vcan0 7DF [8] 02 01 0C 00 00 00 00 00", "can0 18DAF110 [0] remote request".
func formatCandump(iface string, f canFrame) string {
	id := fmt.Sprintf("%X", f.ID)
	if f.ext() {
		id = fmt.Sprintf("%08X", f.ID)
	}
	length := f.Len
	if length == 0 {
		length = len(f.Data)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s [%d]", iface, id, length)
	for _, d := range f.Data {
		fmt.Fprintf(&b, " %02X", d)
	}
	if f.rtr() {
		b.WriteString(" remote request")
	}
	return b.String()
}

// --- SocketCAN translation (pure, platform-independent) ---

// wireFrameToSocketCAN builds the raw struct can_frame (16 bytes) or
// struct canfd_frame (72 bytes) for one wire frame.
func wireFrameToSocketCAN(f canFrame, fdEnabled bool) (raw []byte, isFD bool, err error) {
	canID := f.ID
	if f.ext() {
		canID |= socketCANEFFFlag
	}
	if f.rtr() {
		canID |= socketCANRTRFlag
	}
	length := f.Len
	if length == 0 {
		length = len(f.Data)
	}
	if f.fd() {
		if !fdEnabled {
			return nil, true, fmt.Errorf("can: CAN FD frame dropped: CAN_RAW_FD_FRAMES not enabled on this socket/kernel")
		}
		if length > canMaxFDLen {
			return nil, true, fmt.Errorf("can: FD data length %d exceeds %d", length, canMaxFDLen)
		}
		raw = make([]byte, socketCANFdFrameLen)
		binary.LittleEndian.PutUint32(raw[0:4], canID)
		raw[4] = uint8(length)
		raw[5] = canFDFlagFDF
		if f.brs() {
			raw[5] |= canFDFlagBRS
		}
		if !f.rtr() {
			copy(raw[socketCANFrameHdrLen:], f.Data)
		}
		return raw, true, nil
	}
	if length > canMaxClassicLen {
		return nil, false, fmt.Errorf("can: classic data length %d exceeds %d", length, canMaxClassicLen)
	}
	raw = make([]byte, socketCANFrameLen)
	binary.LittleEndian.PutUint32(raw[0:4], canID)
	raw[4] = uint8(length)
	if !f.rtr() {
		copy(raw[socketCANFrameHdrLen:], f.Data)
	}
	return raw, false, nil
}

// socketCANToWireFrame parses a raw struct can_frame / canfd_frame read
// from the socket. A 72-byte record whose FDF bit is clear and whose
// length fits classic CAN is reported as a classic frame: with FD frames
// enabled some kernels deliver classic frames in the larger struct.
func socketCANToWireFrame(raw []byte, fdEnabled bool) (canFrame, error) {
	var f canFrame
	switch len(raw) {
	case socketCANFrameLen:
		canID := binary.LittleEndian.Uint32(raw[0:4])
		if canID&socketCANErrFlag != 0 {
			return f, fmt.Errorf("can: dropping SocketCAN error frame 0x%08x", canID)
		}
		length := int(raw[4])
		if length > canMaxClassicLen {
			return f, fmt.Errorf("can: classic SocketCAN length %d exceeds %d", length, canMaxClassicLen)
		}
		if socketCANFrameHdrLen+length > len(raw) {
			return f, fmt.Errorf("can: truncated classic SocketCAN frame")
		}
		if canID&socketCANEFFFlag != 0 {
			f.Flags |= canFlagExt
		}
		if canID&socketCANRTRFlag != 0 {
			f.Flags |= canFlagRTR
		}
		f.ID = canID & socketCANFDMask
		if !f.ext() {
			f.ID &= canStdIDMax
		}
		f.Len = length
		if !f.rtr() {
			f.Data = append([]byte(nil), raw[socketCANFrameHdrLen:socketCANFrameHdrLen+length]...)
		}
		return f, nil
	case socketCANFdFrameLen:
		canID := binary.LittleEndian.Uint32(raw[0:4])
		if canID&socketCANErrFlag != 0 {
			return f, fmt.Errorf("can: dropping SocketCAN error frame 0x%08x", canID)
		}
		length := int(raw[4])
		if length > canMaxFDLen {
			return f, fmt.Errorf("can: FD SocketCAN length %d exceeds %d", length, canMaxFDLen)
		}
		if socketCANFrameHdrLen+length > len(raw) {
			return f, fmt.Errorf("can: truncated FD SocketCAN frame")
		}
		if canID&socketCANEFFFlag != 0 {
			f.Flags |= canFlagExt
		}
		if canID&socketCANRTRFlag != 0 {
			f.Flags |= canFlagRTR
		}
		flags := raw[5]
		if flags&canFDFlagFDF != 0 || length > canMaxClassicLen {
			f.Flags |= canFlagFD
			if !fdEnabled {
				return f, fmt.Errorf("can: received CAN FD frame but CAN_RAW_FD_FRAMES is not enabled")
			}
		}
		if flags&canFDFlagBRS != 0 {
			f.Flags |= canFlagBRS
		}
		f.ID = canID & socketCANFDMask
		if !f.ext() {
			f.ID &= canStdIDMax
		}
		f.Len = length
		if !f.rtr() {
			f.Data = append([]byte(nil), raw[socketCANFrameHdrLen:socketCANFrameHdrLen+length]...)
		}
		return f, nil
	default:
		return f, fmt.Errorf("can: unexpected SocketCAN record size %d (want %d or %d)", len(raw), socketCANFrameLen, socketCANFdFrameLen)
	}
}

// --- configuration (flags.go conventions: env-overridable) ---

func canIfaceFromEnv() string { return os.Getenv("CAN_IFACE") }

func canLogEnabled() bool { return os.Getenv("CAN_LOG") == "1" }

// --- SocketCAN connection abstraction (implemented in can_linux.go) ---

type socketCANConn interface {
	WriteFrame(raw []byte) error
	ReadFrame(buf []byte) (int, error)
	Close() error
	FDEnabled() bool
	Iface() string
}

type socketCANBridge struct {
	conn  socketCANConn
	iface string

	mu    sync.Mutex
	rooms map[*canRoom]bool
}

// startSocketCANBridge opens the interface named by CAN_IFACE. On any
// failure it logs and returns nil: the gateway continues room-only.
func startSocketCANBridge(iface string) *socketCANBridge {
	if iface == "" {
		return nil
	}
	conn, err := openSocketCAN(iface)
	if err != nil {
		fmt.Printf("[CAN] SocketCAN iface %q unavailable (%v); continuing room-only\n", iface, err)
		return nil
	}
	b := &socketCANBridge{conn: conn, iface: iface, rooms: make(map[*canRoom]bool)}
	fmt.Printf("[CAN] SocketCAN bridge on %s (CAN FD frames %s)\n", iface, map[bool]string{true: "enabled", false: "not enabled (kernel/socket refused CAN_RAW_FD_FRAMES); FD frames will be dropped"}[conn.FDEnabled()])
	go b.readLoop()
	return b
}

func (b *socketCANBridge) addRoom(room *canRoom) {
	b.mu.Lock()
	b.rooms[room] = true
	b.mu.Unlock()
}

func (b *socketCANBridge) removeRoom(room *canRoom) {
	b.mu.Lock()
	delete(b.rooms, room)
	b.mu.Unlock()
}

func (b *socketCANBridge) writeRoomFrame(f canFrame) {
	raw, isFD, err := wireFrameToSocketCAN(f, b.conn.FDEnabled())
	if err != nil {
		fmt.Printf("[CAN] %v\n", err)
		return
	}
	_ = isFD
	if err := b.conn.WriteFrame(raw); err != nil {
		fmt.Printf("[CAN] SocketCAN write on %s failed: %v\n", b.iface, err)
	}
}

func (b *socketCANBridge) readLoop() {
	buf := make([]byte, socketCANFdFrameLen)
	for {
		n, err := b.conn.ReadFrame(buf)
		if err != nil {
			fmt.Printf("[CAN] SocketCAN read on %s failed: %v (bridge stopped)\n", b.iface, err)
			return
		}
		f, err := socketCANToWireFrame(buf[:n], b.conn.FDEnabled())
		if err != nil {
			fmt.Printf("[CAN] %v\n", err)
			continue
		}
		if canLogEnabled() {
			fmt.Printf("[CAN] %s\n", formatCandump(b.iface, f))
		}
		wire, err := encodeCANFrame(f)
		if err != nil {
			fmt.Printf("[CAN] dropping SocketCAN frame: %v\n", err)
			continue
		}
		b.mu.Lock()
		rooms := make([]*canRoom, 0, len(b.rooms))
		for room := range b.rooms {
			rooms = append(rooms, room)
		}
		b.mu.Unlock()
		for _, room := range rooms {
			room.broadcast(wire, nil)
		}
	}
}

// globalCANBridge is set once from main (CAN_IFACE) before serving.
var globalCANBridge *socketCANBridge

// --- rooms ---

type canRoomClient struct {
	Conn       *websocket.Conn
	WriteMutex sync.Mutex
}

type canRoom struct {
	mu        sync.Mutex
	SessionID string
	Clients   map[*canRoomClient]bool
}

var (
	canRoomsMutex sync.Mutex
	canRooms      = make(map[string]*canRoom)
)

func (room *canRoom) broadcast(msg []byte, except *canRoomClient) {
	room.mu.Lock()
	targets := make([]*canRoomClient, 0, len(room.Clients))
	for other := range room.Clients {
		if other != except {
			targets = append(targets, other)
		}
	}
	room.mu.Unlock()
	for _, other := range targets {
		other.WriteMutex.Lock()
		_ = other.Conn.WriteMessage(websocket.BinaryMessage, msg)
		other.WriteMutex.Unlock()
	}
}

// handleCANGateway is the dumb room broadcast (ble_thread.go thread-room
// pattern) plus the optional SocketCAN bridge. Malformed frames are
// dropped with a log line, never rebroadcast.
func handleCANGateway(w http.ResponseWriter, r *http.Request) {
	sessionID := r.URL.Query().Get("sessionId")
	if sessionID == "" {
		sessionID = "default"
	}

	wsConn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		fmt.Printf("[CAN] WS upgrade error: %v\n", err)
		return
	}

	client := &canRoomClient{Conn: wsConn}

	canRoomsMutex.Lock()
	room, exists := canRooms[sessionID]
	if !exists {
		room = &canRoom{SessionID: sessionID, Clients: make(map[*canRoomClient]bool)}
		canRooms[sessionID] = room
		fmt.Printf("[CAN] Created room: %s\n", sessionID)
		if globalCANBridge != nil {
			globalCANBridge.addRoom(room)
		}
	}
	room.mu.Lock()
	room.Clients[client] = true
	room.mu.Unlock()
	canRoomsMutex.Unlock()

	fmt.Printf("[CAN] Client joined room %s\n", sessionID)

	defer func() {
		wsConn.Close()
		room.mu.Lock()
		delete(room.Clients, client)
		isEmpty := len(room.Clients) == 0
		room.mu.Unlock()
		if isEmpty {
			if globalCANBridge != nil {
				globalCANBridge.removeRoom(room)
			}
			canRoomsMutex.Lock()
			// Only delete if it is still this room (a new room with the
			// same id may have replaced it).
			if canRooms[sessionID] == room {
				delete(canRooms, sessionID)
			}
			canRoomsMutex.Unlock()
			fmt.Printf("[CAN] Cleaned up room %s\n", sessionID)
		}
	}()

	logIface := canIfaceFromEnv()
	if logIface == "" {
		logIface = "room:" + sessionID
	}

	for {
		messageType, msg, err := wsConn.ReadMessage()
		if err != nil {
			return
		}
		if messageType != websocket.BinaryMessage {
			continue
		}
		frame, err := decodeCANFrame(msg)
		if err != nil {
			fmt.Printf("[CAN] Dropped malformed frame in room %s: %v\n", sessionID, err)
			continue
		}
		if canLogEnabled() {
			fmt.Printf("[CAN] %s\n", formatCandump(logIface, frame))
		}
		room.broadcast(msg, client)
		if globalCANBridge != nil {
			globalCANBridge.writeRoomFrame(frame)
		}
	}
}
