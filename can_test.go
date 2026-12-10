package main

import (
	"bytes"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestCANCodecRoundTrip(t *testing.T) {
	fdData := make([]byte, 64)
	for i := range fdData {
		fdData[i] = byte(i)
	}
	cases := []canFrame{
		{Ctrl: 0, ID: 0x7DF, Flags: 0, Data: []byte{0x02, 0x01, 0x0C}},
		{Ctrl: 1, ID: 0x123, Flags: 0, Data: nil},
		{Ctrl: 0, ID: 0x18DAF110, Flags: canFlagExt, Data: []byte{0x10, 0x22}},
		{Ctrl: 2, ID: 0x7FF, Flags: canFlagRTR, Len: 8},
		{Ctrl: 0, ID: 0x12345678, Flags: canFlagExt | canFlagRTR, Len: 3},
		{Ctrl: 0, ID: 0x100, Flags: canFlagFD, Data: fdData},
		{Ctrl: 0, ID: 0x100, Flags: canFlagFD | canFlagBRS, Data: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}},
		{Ctrl: 0, ID: 0x1FFFFFFF, Flags: canFlagExt | canFlagFD | canFlagBRS, Data: fdData},
	}
	for i, want := range cases {
		wire, err := encodeCANFrame(want)
		if err != nil {
			t.Fatalf("case %d encode: %v", i, err)
		}
		wantLen := want.Len
		if wantLen == 0 {
			wantLen = len(want.Data)
		}
		wantPresent := wantLen
		if want.Flags&canFlagRTR != 0 {
			wantPresent = 0
		}
		if len(wire) != canWireHeaderLen+wantPresent || wire[0] != want.Ctrl || int(wire[6]) != wantLen || wire[5] != want.Flags {
			t.Fatalf("case %d wire shape wrong: %x", i, wire)
		}
		got, err := decodeCANFrame(wire)
		if err != nil {
			t.Fatalf("case %d decode: %v", i, err)
		}
		if got.Ctrl != want.Ctrl || got.ID != want.ID || got.Flags != want.Flags || got.Len != wantLen || !bytes.Equal(got.Data, want.Data) {
			t.Fatalf("case %d round-trip = %+v, want %+v", i, got, want)
		}
	}
}

func TestCANCodecExactBytes(t *testing.T) {
	wire, err := encodeCANFrame(canFrame{Ctrl: 1, ID: 0x7DF, Flags: 0, Data: []byte{0x02, 0x01}})
	if err != nil {
		t.Fatal(err)
	}
	// [ctrl][id u32 LE][flags][len][data]
	want := []byte{0x01, 0xDF, 0x07, 0x00, 0x00, 0x00, 0x02, 0x02, 0x01}
	if !bytes.Equal(wire, want) {
		t.Fatalf("wire = %x, want %x", wire, want)
	}
	extWire, err := encodeCANFrame(canFrame{Ctrl: 0, ID: 0x18DAF110, Flags: canFlagExt, Data: []byte{0xAA}})
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint32(extWire[1:5]); got != 0x18DAF110 {
		t.Fatalf("ext id LE = 0x%x", got)
	}
}

func TestCANDecodeGuards(t *testing.T) {
	valid, _ := encodeCANFrame(canFrame{Ctrl: 0, ID: 0x7DF, Data: []byte{1, 2, 3, 4, 5, 6, 7, 8}})
	bad := map[string][]byte{
		"empty":                {},
		"short header":         valid[:6],
		"truncated payload":    valid[:len(valid)-1],
		"trailing junk":        append(append([]byte(nil), valid...), 0xFF),
		"len over 64":          {0, 0xDF, 0x07, 0, 0, canFlagFD, 65},
		"classic len 9":        {0, 0xDF, 0x07, 0, 0, 0, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9},
		"std id too large":     {0, 0x00, 0x08, 0, 0, 0, 0},
		"ext id too large":     {0, 0x00, 0x00, 0x00, 0x20, canFlagExt, 0},
		"unknown flag bit":     {0, 0xDF, 0x07, 0, 0, 0x10, 0},
		"len byte mismatch":    {0, 0xDF, 0x07, 0, 0, 0, 4, 1, 2},
		"rtr trailing payload": {0, 0xDF, 0x07, 0, 0, canFlagRTR, 8, 0},
	}
	for name, msg := range bad {
		if _, err := decodeCANFrame(msg); err == nil {
			t.Fatalf("%s: decode unexpectedly succeeded on %x", name, msg)
		}
	}
	// A len byte of 9 with the FD flag set and 9 bytes present is fine.
	fd9 := append([]byte{0, 0xDF, 0x07, 0, 0, canFlagFD, 9}, make([]byte, 9)...)
	if _, err := decodeCANFrame(fd9); err != nil {
		t.Fatalf("fd len 9 should decode: %v", err)
	}
	// Frontend/engine RTR wire shape: header only, len byte = requested length.
	rtrWire := []byte{0x02, 0xFF, 0x07, 0x00, 0x00, canFlagRTR, 8}
	gotRTR, err := decodeCANFrame(rtrWire)
	if err != nil {
		t.Fatalf("rtr header-only frame should decode: %v", err)
	}
	if gotRTR.Ctrl != 2 || gotRTR.ID != 0x7FF || gotRTR.Flags != canFlagRTR || gotRTR.Len != 8 || len(gotRTR.Data) != 0 {
		t.Fatalf("rtr parse = %+v", gotRTR)
	}
	encodedRTR, err := encodeCANFrame(canFrame{Ctrl: 2, ID: 0x7FF, Flags: canFlagRTR, Len: 8})
	if err != nil || !bytes.Equal(encodedRTR, rtrWire) {
		t.Fatalf("rtr encode = %x, err=%v, want %x", encodedRTR, err, rtrWire)
	}
}

func TestCANEncodeGuards(t *testing.T) {
	cases := []canFrame{
		{ID: 0x7DF, Flags: 0x10},
		{ID: 0x800, Flags: 0},
		{ID: 0x20000000, Flags: canFlagExt},
		{ID: 0x7DF, Flags: 0, Data: make([]byte, 9)},
		{ID: 0x7DF, Flags: canFlagFD, Data: make([]byte, 65)},
	}
	for i, f := range cases {
		if _, err := encodeCANFrame(f); err == nil {
			t.Fatalf("case %d: encode unexpectedly succeeded for %+v", i, f)
		}
	}
}

func TestFormatCandump(t *testing.T) {
	cases := []struct {
		frame canFrame
		want  string
	}{
		{canFrame{ID: 0x7DF, Data: []byte{0x02, 0x01, 0x0C}}, "vcan0 7DF [3] 02 01 0C"},
		{canFrame{ID: 0x18DAF110, Flags: canFlagExt, Data: []byte{0x10}}, "vcan0 18DAF110 [1] 10"},
		{canFrame{ID: 0x123, Flags: canFlagRTR, Len: 8}, "vcan0 123 [8] remote request"},
		{canFrame{ID: 0, Data: nil}, "vcan0 0 [0]"},
	}
	for i, tc := range cases {
		if got := formatCandump("vcan0", tc.frame); got != tc.want {
			t.Fatalf("case %d: formatCandump = %q, want %q", i, got, tc.want)
		}
	}
}

func TestWireFrameToSocketCAN(t *testing.T) {
	// Classic standard data.
	raw, isFD, err := wireFrameToSocketCAN(canFrame{ID: 0x7DF, Data: []byte{0x02, 0x01}}, false)
	if err != nil || isFD || len(raw) != 16 {
		t.Fatalf("classic: raw=%x isFD=%v err=%v", raw, isFD, err)
	}
	if got := binary.LittleEndian.Uint32(raw[0:4]); got != 0x7DF {
		t.Fatalf("classic can_id = 0x%x", got)
	}
	if raw[4] != 2 || raw[8] != 0x02 || raw[9] != 0x01 || raw[10] != 0 {
		t.Fatalf("classic layout wrong: %x", raw)
	}
	// Classic extended RTR carries its requested DLC in the SocketCAN len
	// byte, with no payload bytes in the record data area.
	raw, _, err = wireFrameToSocketCAN(canFrame{ID: 0x18DAF110, Flags: canFlagExt | canFlagRTR, Len: 3}, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint32(raw[0:4]); got != 0x18DAF110|socketCANEFFFlag|socketCANRTRFlag {
		t.Fatalf("ext/rtr can_id = 0x%08x", got)
	}
	if raw[4] != 3 {
		t.Fatalf("ext/rtr socketcan len = %d, want requested length 3", raw[4])
	}
	// FD with BRS, enabled.
	data := make([]byte, 64)
	for i := range data {
		data[i] = byte(63 - i)
	}
	raw, isFD, err = wireFrameToSocketCAN(canFrame{ID: 0x100, Flags: canFlagFD | canFlagBRS, Data: data}, true)
	if err != nil || !isFD || len(raw) != 72 {
		t.Fatalf("fd: len=%d isFD=%v err=%v", len(raw), isFD, err)
	}
	if raw[4] != 64 || raw[5] != canFDFlagFDF|canFDFlagBRS || raw[8] != 63 || raw[71] != 0 {
		t.Fatalf("fd layout wrong: len=%d flags=0x%x data0=%d dataLast=%d", raw[4], raw[5], raw[8], raw[71])
	}
	// FD refused when the socket/kernel did not enable it.
	if _, _, err := wireFrameToSocketCAN(canFrame{ID: 0x100, Flags: canFlagFD, Data: data[:8]}, false); err == nil {
		t.Fatal("FD frame with fdEnabled=false unexpectedly accepted")
	}
	// Classic overflow refused.
	if _, _, err := wireFrameToSocketCAN(canFrame{ID: 0x100, Data: make([]byte, 9)}, true); err == nil {
		t.Fatal("classic 9-byte frame unexpectedly accepted")
	}
}

func TestSocketCANToWireFrame(t *testing.T) {
	// Classic 16-byte, extended.
	raw := make([]byte, 16)
	binary.LittleEndian.PutUint32(raw[0:4], 0x1234567|socketCANEFFFlag)
	raw[4] = 3
	copy(raw[8:], []byte{9, 8, 7})
	f, err := socketCANToWireFrame(raw, false)
	if err != nil {
		t.Fatal(err)
	}
	if f.ID != 0x1234567 || f.Flags != canFlagExt || f.Len != 3 || !bytes.Equal(f.Data, []byte{9, 8, 7}) || f.Ctrl != 0 {
		t.Fatalf("classic parse = %+v", f)
	}
	// Classic RTR: len byte is the requested length, payload bytes ignored.
	rawRTR := make([]byte, 16)
	binary.LittleEndian.PutUint32(rawRTR[0:4], 0x123|socketCANRTRFlag)
	rawRTR[4] = 8
	copy(rawRTR[8:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	fRTR, err := socketCANToWireFrame(rawRTR, false)
	if err != nil {
		t.Fatal(err)
	}
	if fRTR.ID != 0x123 || fRTR.Flags != canFlagRTR || fRTR.Len != 8 || len(fRTR.Data) != 0 {
		t.Fatalf("classic RTR parse = %+v", fRTR)
	}
	// Error frames dropped.
	binary.LittleEndian.PutUint32(raw[0:4], socketCANErrFlag|0x123)
	if _, err := socketCANToWireFrame(raw, false); err == nil {
		t.Fatal("error frame unexpectedly accepted")
	}
	// FD 72-byte with FDF+BRS.
	rawFD := make([]byte, 72)
	binary.LittleEndian.PutUint32(rawFD[0:4], 0x100)
	rawFD[4] = 20
	rawFD[5] = canFDFlagFDF | canFDFlagBRS
	for i := 0; i < 20; i++ {
		rawFD[8+i] = byte(i)
	}
	f, err = socketCANToWireFrame(rawFD, true)
	if err != nil {
		t.Fatal(err)
	}
	if f.Flags != canFlagFD|canFlagBRS || f.Len != 20 || len(f.Data) != 20 || f.Data[19] != 19 {
		t.Fatalf("fd parse = %+v flags=0x%x", f, f.Flags)
	}
	if _, err := socketCANToWireFrame(rawFD, false); err == nil {
		t.Fatal("FD frame accepted with fdEnabled=false")
	}
	// 72-byte record, FDF clear, len<=8: classic frame in fd struct.
	rawFD[5] = 0
	rawFD[4] = 8
	f, err = socketCANToWireFrame(rawFD, true)
	if err != nil {
		t.Fatal(err)
	}
	if f.Flags != 0 || f.Len != 8 || len(f.Data) != 8 {
		t.Fatalf("classic-in-fd-struct parse = %+v", f)
	}
	// Bad sizes.
	for _, n := range []int{0, 8, 17, 71, 73} {
		if _, err := socketCANToWireFrame(make([]byte, n), true); err == nil {
			t.Fatalf("size %d unexpectedly accepted", n)
		}
	}
	// Round trip wire -> socket -> wire.
	in := canFrame{Ctrl: 3, ID: 0x1ABCDEFF, Flags: canFlagExt | canFlagFD | canFlagBRS, Data: []byte{5, 4, 3, 2, 1}}
	raw2, _, err := wireFrameToSocketCAN(in, true)
	if err != nil {
		t.Fatal(err)
	}
	out, err := socketCANToWireFrame(raw2, true)
	if err != nil {
		t.Fatal(err)
	}
	if out.ID != in.ID || out.Flags != in.Flags || out.Len != len(in.Data) || !bytes.Equal(out.Data, in.Data) {
		t.Fatalf("socket round-trip = %+v want %+v", out, in)
	}
	// RTR round trip preserves requested length without payload bytes.
	rtrIn := canFrame{Ctrl: 4, ID: 0x123, Flags: canFlagRTR, Len: 8}
	rtrWire, err := encodeCANFrame(rtrIn)
	if err != nil {
		t.Fatal(err)
	}
	rtrDecoded, err := decodeCANFrame(rtrWire)
	if err != nil {
		t.Fatal(err)
	}
	if rtrDecoded.Len != 8 || len(rtrDecoded.Data) != 0 {
		t.Fatalf("rtr wire round-trip = %+v", rtrDecoded)
	}
	rtrRaw, _, err := wireFrameToSocketCAN(rtrDecoded, false)
	if err != nil {
		t.Fatal(err)
	}
	rtrOut, err := socketCANToWireFrame(rtrRaw, false)
	if err != nil {
		t.Fatal(err)
	}
	if rtrOut.ID != rtrIn.ID || rtrOut.Flags != canFlagRTR || rtrOut.Len != 8 || len(rtrOut.Data) != 0 {
		t.Fatalf("rtr socket round-trip = %+v", rtrOut)
	}
}

// TestCANRoomRelay drives the real handler: two clients in one room relay
// a valid frame verbatim, the sender does not get its own frame echoed,
// and a malformed frame is dropped rather than broadcast.
func TestCANRoomRelay(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/can-gateway", handleCANGateway)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/can-gateway?sessionId=can-room-relay-test"

	dial := func() *websocket.Conn {
		t.Helper()
		c, _, err := websocket.DefaultDialer.Dial(url, nil)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		return c
	}
	a, b := dial(), dial()
	defer a.Close()
	defer b.Close()

	frame, err := encodeCANFrame(canFrame{Ctrl: 1, ID: 0x18DAF110, Flags: canFlagExt | canFlagFD | canFlagBRS, Data: []byte{0x02, 0x01, 0x0C, 0x00}})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.WriteMessage(websocket.BinaryMessage, frame); err != nil {
		t.Fatal(err)
	}
	if err := b.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	mt, got, err := b.ReadMessage()
	if err != nil {
		t.Fatalf("b read: %v", err)
	}
	if mt != websocket.BinaryMessage || !bytes.Equal(got, frame) {
		t.Fatalf("b got type=%d %x, want verbatim %x", mt, got, frame)
	}
	// Sender must not receive its own frame back.
	if err := a.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.ReadMessage(); err == nil {
		t.Fatal("a received its own frame echoed back")
	}
	// Malformed frame: dropped, not broadcast.
	if err := a.WriteMessage(websocket.BinaryMessage, []byte{0x00, 0x01}); err != nil {
		t.Fatal(err)
	}
	if err := b.SetReadDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.ReadMessage(); err == nil {
		t.Fatal("b received malformed frame relayed")
	}
}
