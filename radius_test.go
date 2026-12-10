package main

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// --- fake RADIUS server helpers (independent re-implementations of the
// RFC 2865/2869/2548 server side, so the gateway is checked against the
// specs rather than against itself) ---

func testMD5(parts ...[]byte) []byte {
	h := md5.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func testAttr(typ byte, value []byte) []byte {
	out := []byte{typ, uint8(len(value) + 2)}
	return append(out, value...)
}

// testMPPEEncryptRFC builds an RFC 2548 salted value with a Key-Length
// prefix: plaintext = [keyLen][key][zero padding to a 16-byte multiple].
func testMPPEEncryptRFC(key, salt, reqAuth, secret []byte) []byte {
	plain := []byte{byte(len(key))}
	plain = append(plain, key...)
	for len(plain)%16 != 0 {
		plain = append(plain, 0)
	}
	out := append([]byte(nil), salt...)
	var prev []byte
	for i := 0; i < len(plain); i += 16 {
		var stream []byte
		if i == 0 {
			stream = testMD5(secret, reqAuth, salt)
		} else {
			stream = testMD5(secret, prev)
		}
		c := make([]byte, 16)
		for j := 0; j < 16; j++ {
			c[j] = plain[i+j] ^ stream[j]
		}
		out = append(out, c...)
		prev = c
	}
	return out
}

// testMPPEEncryptEngine builds the esp32sim-native-client variant:
// salt carried but not hashed, no Key-Length prefix, raw key bytes.
func testMPPEEncryptEngine(key, salt, reqAuth, secret []byte) []byte {
	out := append([]byte(nil), salt...)
	var prev []byte
	for i := 0; i < len(key); i += 16 {
		var stream []byte
		if i == 0 {
			stream = testMD5(secret, reqAuth)
		} else {
			stream = testMD5(secret, prev, reqAuth)
		}
		c := make([]byte, 16)
		for j := 0; j < 16; j++ {
			c[j] = key[i+j] ^ stream[j]
		}
		out = append(out, c...)
		prev = c
	}
	return out
}

func testVSA(vendorType byte, value []byte) []byte {
	sub := []byte{vendorType, uint8(len(value) + 2)}
	sub = append(sub, value...)
	v := make([]byte, 4)
	binary.BigEndian.PutUint32(v, radiusVendorMicrosoft)
	v = append(v, sub...)
	return testAttr(radiusAttrVendorSpecific, v)
}

// buildResponse mirrors a real server: attributes, then
// Message-Authenticator (computed with the Request Authenticator in the
// Authenticator field, its own value zeroed), then the Response
// Authenticator over everything.
func buildResponse(code, id byte, reqAuth [16]byte, secret, attrs []byte) []byte {
	full := append([]byte(nil), attrs...)
	full = append(full, testAttr(radiusAttrMessageAuthenticator, make([]byte, 16))...)
	maAt := 20 + len(full) - 16
	pkt := make([]byte, 20+len(full))
	pkt[0] = code
	pkt[1] = id
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	copy(pkt[4:20], reqAuth[:]) // calculate MA with Request Authenticator in place
	copy(pkt[20:], full)
	mac := testHMACMD5(secret, pkt)
	copy(pkt[maAt:maAt+16], mac)
	// Response Authenticator = MD5(header(4) || reqAuth || attrs || secret)
	var zero [16]byte
	copy(pkt[4:20], zero[:])
	copy(pkt[4:20], testMD5(pkt[0:4], reqAuth[:], pkt[20:], secret))
	return pkt
}

func testHMACMD5(secret, data []byte) []byte {
	// HMAC-MD5 via crypto/hmac would import more; md5-based manual HMAC:
	block := make([]byte, 64)
	copy(block, secret)
	if len(secret) > 64 {
		copy(block, testMD5(secret))
	}
	ipad := make([]byte, 64)
	opad := make([]byte, 64)
	for i := range block {
		ipad[i] = block[i] ^ 0x36
		opad[i] = block[i] ^ 0x5c
	}
	inner := testMD5(ipad, data)
	return testMD5(opad, inner)
}

func testPending(t *testing.T, secret []byte, auth [16]byte) *radiusPending {
	t.Helper()
	// Deterministic pending; packet itself is irrelevant to the parser.
	return &radiusPending{id: 42, authenticator: auth, packet: []byte{1, 42}}
}

func TestBuildAccessRequest(t *testing.T) {
	secret := []byte("testingsecret")
	var auth [16]byte
	for i := range auth {
		auth[i] = byte(i + 1)
	}
	eap := []byte{2, 7, 0, 10, 1, 'b', 'o', 'b', '@', 'x'}
	pkt := buildAccessRequest(9, auth, eap, "bob@x", []byte("st8"), secret)
	if pkt[0] != 1 || pkt[1] != 9 {
		t.Fatalf("header code/id = %d/%d", pkt[0], pkt[1])
	}
	if int(binary.BigEndian.Uint16(pkt[2:4])) != len(pkt) {
		t.Fatalf("length field %d != packet %d", binary.BigEndian.Uint16(pkt[2:4]), len(pkt))
	}
	if !bytes.Equal(pkt[4:20], auth[:]) {
		t.Fatal("authenticator mismatch")
	}
	var gotEAP, gotUser, gotState []byte
	maAt := -1
	for i := 20; i < len(pkt); {
		typ, l := pkt[i], int(pkt[i+1])
		v := pkt[i+2 : i+l]
		switch typ {
		case radiusAttrEAPMessage:
			gotEAP = append(gotEAP, v...)
		case radiusAttrUserName:
			gotUser = v
		case radiusAttrState:
			gotState = v
		case radiusAttrMessageAuthenticator:
			maAt = i + 2
		}
		i += l
	}
	if !bytes.Equal(gotEAP, eap) || string(gotUser) != "bob@x" || string(gotState) != "st8" {
		t.Fatalf("attrs eap=%x user=%q state=%q", gotEAP, gotUser, gotState)
	}
	if maAt < 0 {
		t.Fatal("no Message-Authenticator")
	}
	probe := append([]byte(nil), pkt...)
	copy(probe[maAt:maAt+16], make([]byte, 16))
	if !bytes.Equal(testHMACMD5(secret, probe), pkt[maAt:maAt+16]) {
		t.Fatal("Message-Authenticator does not verify")
	}

	// Default user-name and EAP fragmentation at 253 bytes.
	big := make([]byte, 600)
	big[0] = 2
	binary.BigEndian.PutUint16(big[2:4], 600)
	pkt2 := buildAccessRequest(10, auth, big, "", nil, secret)
	var got2 []byte
	chunks := 0
	for i := 20; i < len(pkt2); {
		typ, l := pkt2[i], int(pkt2[i+1])
		if typ == radiusAttrUserName && string(pkt2[i+2:i+l]) != "esp32sim" {
			t.Fatalf("default user-name = %q", pkt2[i+2:i+l])
		}
		if typ == radiusAttrEAPMessage {
			chunks++
			got2 = append(got2, pkt2[i+2:i+l]...)
		}
		i += l
	}
	if chunks != 3 || !bytes.Equal(got2, big) {
		t.Fatalf("fragmentation chunks=%d reassembled=%d bytes", chunks, len(got2))
	}
}

func TestEAPIdentityUserName(t *testing.T) {
	if got := eapIdentityUserName([]byte{2, 7, 0, 10, 1, 'b', 'o', 'b', '@', 'x'}); got != "bob@x" {
		t.Fatalf("identity = %q", got)
	}
	if got := eapIdentityUserName([]byte{1, 7, 0, 5, 1}); got != "" {
		t.Fatalf("request code identity = %q", got)
	}
	if got := eapIdentityUserName([]byte{2, 7, 0, 6, 4, 0xAA}); got != "" {
		t.Fatalf("non-identity type = %q", got)
	}
}

func TestPMKControlFrameShape(t *testing.T) {
	k32 := bytes.Repeat([]byte{7}, 32)
	f := pmkControlFrame(k32)
	if len(f) != 33 || f[0] != 0x01 || !bytes.Equal(f[1:], k32) || !isPMKControlFrame(f) {
		t.Fatalf("32-byte form wrong: %x", f)
	}
	f64 := pmkControlFrame(bytes.Repeat([]byte{9}, 64))
	if len(f64) != 65 || !isPMKControlFrame(f64) {
		t.Fatalf("64-byte form wrong length %d", len(f64))
	}
	if isPMKControlFrame([]byte{2, 7, 0, 10, 1, 'b', 'o', 'b', '@', 'x'}) {
		t.Fatal("EAP response mistaken for PMK control frame")
	}
	if isPMKControlFrame([]byte{3, 7, 0, 4}) || isPMKControlFrame(nil) {
		t.Fatal("EAP-Success/empty mistaken for PMK control frame")
	}
}

func TestParseAcceptRFC2548VSA(t *testing.T) {
	secret := []byte("testing-secret")
	var reqAuth [16]byte
	for i := range reqAuth {
		reqAuth[i] = byte(0xA0 + i)
	}
	msk := make([]byte, 64)
	for i := range msk {
		msk[i] = uint8(i)
	}
	var attrs []byte
	attrs = append(attrs, testAttr(radiusAttrEAPMessage, []byte{3, 7, 0, 4})...)
	attrs = append(attrs, testVSA(radiusVendorTypeMPPE, testMPPEEncryptRFC(msk[:32], []byte{0x80, 0x01}, reqAuth[:], secret))...)
	attrs = append(attrs, testVSA(radiusVendorTypeMPPE2, testMPPEEncryptRFC(msk[32:], []byte{0x80, 0x02}, reqAuth[:], secret))...)
	resp := buildResponse(radiusCodeAccessAccept, 42, reqAuth, secret, attrs)

	parsed, err := parseRadiusResponse(resp, testPending(t, secret, reqAuth), secret)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.code != 2 || !bytes.Equal(parsed.eap, []byte{3, 7, 0, 4}) {
		t.Fatalf("parsed = %+v eap=%x", parsed, parsed.eap)
	}
	if !bytes.Equal(parsed.key, msk) {
		t.Fatalf("key = %x, want MSK %x", parsed.key, msk)
	}
}

func TestParseAcceptFlatEngineVariant(t *testing.T) {
	secret := []byte("testing-secret")
	var reqAuth [16]byte
	for i := range reqAuth {
		reqAuth[i] = byte(i)
	}
	send := bytes.Repeat([]byte{0x11}, 32)
	recv := bytes.Repeat([]byte{0x22}, 32)
	var attrs []byte
	attrs = append(attrs, testAttr(16, testMPPEEncryptEngine(send, []byte{0x12, 0x34}, reqAuth[:], secret))...)
	attrs = append(attrs, testAttr(17, testMPPEEncryptEngine(recv, []byte{0x12, 0x35}, reqAuth[:], secret))...)
	resp := buildResponse(radiusCodeAccessAccept, 42, reqAuth, secret, attrs)

	parsed, err := parseRadiusResponse(resp, testPending(t, secret, reqAuth), secret)
	if err != nil {
		t.Fatal(err)
	}
	want := append(append([]byte(nil), send...), recv...)
	if !bytes.Equal(parsed.key, want) {
		t.Fatalf("key = %x, want %x", parsed.key, want)
	}

	// Send-Key only: 32-byte PMK form.
	var attrs1 []byte
	attrs1 = append(attrs1, testAttr(16, testMPPEEncryptEngine(send, []byte{0x12, 0x34}, reqAuth[:], secret))...)
	resp1 := buildResponse(radiusCodeAccessAccept, 42, reqAuth, secret, attrs1)
	parsed1, err := parseRadiusResponse(resp1, testPending(t, secret, reqAuth), secret)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(parsed1.key, send) {
		t.Fatalf("send-only key = %x, want %x", parsed1.key, send)
	}
}

func TestParseResponseRejectsBadPackets(t *testing.T) {
	secret := []byte("testing-secret")
	var reqAuth [16]byte
	resp := buildResponse(radiusCodeAccessAccept, 42, reqAuth, secret, testAttr(radiusAttrEAPMessage, []byte{3, 7, 0, 4}))
	pending := testPending(t, secret, reqAuth)

	// Wrong identifier.
	badID := buildResponse(radiusCodeAccessAccept, 43, reqAuth, secret, testAttr(radiusAttrEAPMessage, []byte{3, 7, 0, 4}))
	if _, err := parseRadiusResponse(badID, pending, secret); err == nil {
		t.Fatal("wrong id accepted")
	}
	// Corrupted Response Authenticator.
	corrupt := append([]byte(nil), resp...)
	corrupt[5] ^= 0xFF
	if _, err := parseRadiusResponse(corrupt, pending, secret); err == nil {
		t.Fatal("bad response authenticator accepted")
	}
	// Corrupted Message-Authenticator (last 16 bytes) — recompute the
	// Response Authenticator over the corruption so only the MA check
	// can catch it.
	badMA := append([]byte(nil), resp...)
	badMA[len(badMA)-1] ^= 0xFF
	copy(badMA[4:20], testMD5(badMA[0:4], reqAuth[:], badMA[20:], secret))
	if _, err := parseRadiusResponse(badMA, pending, secret); err == nil {
		t.Fatal("bad message authenticator accepted")
	}
	// Wrong secret.
	if _, err := parseRadiusResponse(resp, pending, []byte("wrong")); err == nil {
		t.Fatal("wrong secret accepted")
	}
	// Truncated / nonsense code.
	if _, err := parseRadiusResponse(resp[:10], pending, secret); err == nil {
		t.Fatal("truncated accepted")
	}
	if _, err := parseRadiusResponse(buildResponse(99, 42, reqAuth, secret, nil), pending, secret); err == nil {
		t.Fatal("unknown code accepted")
	}
}

// fakeRadiusServer is a minimal UDP RADIUS server for the loopback test:
// first request -> Access-Challenge (EAP + State), second -> Access-Accept
// (no EAP, RFC 2548 VSA keys). It records what it received for asserts.
type fakeRadiusServer struct {
	conn     *net.UDPConn
	secret   []byte
	msk      []byte
	chalEAP  []byte
	state    []byte
	gotEAP   [][]byte
	gotState [][]byte
	gotUser  []string
	errCh    chan error
	done     chan struct{}
}

func (s *fakeRadiusServer) serve(t *testing.T) {
	defer close(s.errCh)
	defer close(s.done)
	buf := make([]byte, 4096)
	for round := 0; round < 2; round++ {
		n, from, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			s.errCh <- err
			return
		}
		req := append([]byte(nil), buf[:n]...)
		if len(req) < 20 || req[0] != 1 {
			s.errCh <- errors.New("fake server: not an Access-Request")
			return
		}
		var reqAuth [16]byte
		copy(reqAuth[:], req[4:20])
		var eap, state, user []byte
		maAt := -1
		for i := 20; i < len(req); {
			typ, l := req[i], int(req[i+1])
			if l < 2 || i+l > len(req) {
				s.errCh <- errors.New("fake server: malformed attribute")
				return
			}
			v := req[i+2 : i+l]
			switch typ {
			case radiusAttrEAPMessage:
				eap = append(eap, v...)
			case radiusAttrState:
				state = append([]byte(nil), v...)
			case radiusAttrUserName:
				user = append([]byte(nil), v...)
			case radiusAttrMessageAuthenticator:
				maAt = i + 2
			}
			i += l
		}
		if maAt < 0 {
			s.errCh <- errors.New("fake server: no Message-Authenticator in request")
			return
		}
		probe := append([]byte(nil), req...)
		copy(probe[maAt:maAt+16], make([]byte, 16))
		if !bytes.Equal(testHMACMD5(s.secret, probe), req[maAt:maAt+16]) {
			s.errCh <- errors.New("fake server: request Message-Authenticator invalid")
			return
		}
		s.gotEAP = append(s.gotEAP, eap)
		s.gotState = append(s.gotState, state)
		s.gotUser = append(s.gotUser, string(user))

		var resp []byte
		if round == 0 {
			var attrs []byte
			attrs = append(attrs, testAttr(radiusAttrEAPMessage, s.chalEAP)...)
			attrs = append(attrs, testAttr(radiusAttrState, s.state)...)
			resp = buildResponse(radiusCodeAccessChallenge, req[1], reqAuth, s.secret, attrs)
		} else {
			var attrs []byte
			attrs = append(attrs, testVSA(radiusVendorTypeMPPE, testMPPEEncryptRFC(s.msk[:32], []byte{0x80, 0x11}, reqAuth[:], s.secret))...)
			attrs = append(attrs, testVSA(radiusVendorTypeMPPE2, testMPPEEncryptRFC(s.msk[32:], []byte{0x80, 0x12}, reqAuth[:], s.secret))...)
			resp = buildResponse(radiusCodeAccessAccept, req[1], reqAuth, s.secret, attrs)
		}
		if _, err := s.conn.WriteToUDP(resp, from); err != nil {
			s.errCh <- err
			return
		}
	}
}

// TestRadiusGatewayLoopback drives the real WS handler against the fake
// UDP server: Identity -> Challenge(EAP+State) relayed verbatim ->
// Response (State echoed) -> Accept without EAP yields a synthesized
// EAP-Success followed by the 0x01||MSK control frame.
func TestRadiusGatewayLoopback(t *testing.T) {
	secret := []byte("testingsecret")
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	_ = udpConn.SetReadDeadline(time.Now().Add(10 * time.Second))

	identityEAP := []byte{2, 7, 0, 11, 1, 'b', 'o', 'b', '@', 'x', 'y'}
	chalEAP := []byte{1, 8, 0, 7, 4, 'x', 'y'}
	respEAP := []byte{2, 8, 0, 7, 4, 'p', 'q'}
	msk := make([]byte, 64)
	for i := range msk {
		msk[i] = uint8(i * 3)
	}
	srv := &fakeRadiusServer{
		conn: udpConn, secret: secret, msk: msk,
		chalEAP: chalEAP, state: []byte("state-abc"), errCh: make(chan error, 1), done: make(chan struct{}),
	}
	go srv.serve(t)

	t.Setenv("RADIUS_ADDR", udpConn.LocalAddr().String())

	mux := http.NewServeMux()
	mux.HandleFunc("/api/radius-gateway", handleRadiusGateway)
	hs := httptest.NewServer(mux)
	defer hs.Close()
	url := "ws" + strings.TrimPrefix(hs.URL, "http") + "/api/radius-gateway?sessionId=radius-loopback-test&secret=testingsecret"

	ws, _, err := websocket.DefaultDialer.Dial(url, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer ws.Close()

	readBin := func(what string) []byte {
		t.Helper()
		if err := ws.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		mt, msg, err := ws.ReadMessage()
		if err != nil {
			t.Fatalf("%s: read: %v", what, err)
		}
		if mt != websocket.BinaryMessage {
			t.Fatalf("%s: message type %d, want binary", what, mt)
		}
		return msg
	}

	// 1) Identity in, Challenge EAP back verbatim.
	if err := ws.WriteMessage(websocket.BinaryMessage, identityEAP); err != nil {
		t.Fatal(err)
	}
	if got := readBin("challenge"); !bytes.Equal(got, chalEAP) {
		t.Fatalf("challenge relay = %x, want %x", got, chalEAP)
	}

	// 2) Response in -> Accept without EAP: synthesized Success (id of
	//    the last EAP packet = 8), then 0x01||MSK.
	if err := ws.WriteMessage(websocket.BinaryMessage, respEAP); err != nil {
		t.Fatal(err)
	}
	if got := readBin("synthesized success"); !bytes.Equal(got, []byte{3, 8, 0, 4}) {
		t.Fatalf("synthesized EAP-Success = %x, want [3 8 0 4]", got)
	}
	wantKey := append([]byte{0x01}, msk...)
	if got := readBin("pmk frame"); !bytes.Equal(got, wantKey) {
		t.Fatalf("pmk frame = %x (len %d), want %x", got, len(got), wantKey)
	}

	// Server-side assertions: EAP relay, State echo, User-Name. Wait for
	// the fake server goroutine to finish so reads of its recordings are
	// synchronized with its writes.
	select {
	case <-srv.done:
	case <-time.After(2 * time.Second):
		t.Fatal("fake RADIUS server did not finish its two rounds")
	}

	if len(srv.gotEAP) != 2 || !bytes.Equal(srv.gotEAP[0], identityEAP) || !bytes.Equal(srv.gotEAP[1], respEAP) {
		t.Fatalf("server saw EAPs %x", srv.gotEAP)
	}
	if string(srv.gotUser[0]) != "bob@xy" {
		t.Fatalf("server saw User-Name %q", srv.gotUser[0])
	}
	if string(srv.gotState[1]) != "state-abc" {
		t.Fatalf("server saw State %q on second request", srv.gotState[1])
	}
	select {
	case err := <-srv.errCh:
		if err != nil {
			t.Fatalf("fake server: %v", err)
		}
	default:
	}
}
