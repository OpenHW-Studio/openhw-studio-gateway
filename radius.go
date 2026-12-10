package main

// Enterprise Wi-Fi RADIUS gateway: /api/radius-gateway?sessionId=<room>&secret=<shared>
//
// The engine (esp32sim_wifi_radius* ABI, docs/wasm.md "Enterprise modes")
// is a single-station EAP pass-through: it hands the host each EAP packet
// the supplicant sends and only starts the 4-way handshake when the host
// delivers a PMK/MSK. This endpoint is that host for a browser client:
// the frontend forwards engine EAP packets here, the gateway speaks
// RADIUS (RFC 2865/2869) to a real server, forwards answers back, and on
// Access-Accept delivers the keys. EAP-TLS state is connection-less
// per-packet, so a stateless per-packet proxy works.
//
// Frontend<->gateway wire (binary WebSocket messages):
//
//	frontend -> gateway: one complete raw EAP packet per message
//	                     (code/id/length/type...), exactly as drained
//	                     from esp32sim_wifi_radius_take. The 0x01-PMK
//	                     control shape (below) is gateway->frontend
//	                     only; if it ever arrives inbound it is logged
//	                     and dropped, never proxied into RADIUS.
//	gateway -> frontend: (a) raw EAP packets relayed from the RADIUS
//	                     server (Access-Challenge EAP, Access-Accept
//	                     EAP if present, else a synthesized EAP-Success),
//	                     and (b) key delivery: 0x01 || PMK(32 bytes), or
//	                     0x01 || MSK(64 bytes = MPPE-Send-Key ||
//	                     MPPE-Recv-Key) when both halves are present.
//	                     The PMK frame is always sent AFTER the EAP
//	                     packet that completes authentication.
//
// One outstanding Access-Request per room (the engine is a single
// station): further EAP packets queue FIFO. The first client in a room
// is its owner and the only one that receives answers; EAP from other
// clients in the room is logged and dropped. When the owner leaves the
// room session is discarded.
//
// Server: RADIUS_ADDR env (default 127.0.0.1:1812). Secret: ?secret=
// query value, else RADIUS_SECRET env, else "testingsecret" with a
// startup warning (local-development default only).

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// RADIUS codes (RFC 2865).
const (
	radiusCodeAccessRequest   = 1
	radiusCodeAccessAccept    = 2
	radiusCodeAccessReject    = 3
	radiusCodeAccessChallenge = 11
)

// RADIUS attribute types.
const (
	radiusAttrUserName             = 1
	radiusAttrNASIPAddress         = 4
	radiusAttrNASPort              = 5
	radiusAttrState                = 33
	radiusAttrNASPortType          = 61
	radiusAttrEAPMessage           = 79
	radiusAttrMessageAuthenticator = 80
	radiusAttrVendorSpecific       = 26
)

// Microsoft vendor-specific MPPE key sub-types (RFC 2548): carried inside
// a type-26 Vendor-Specific attribute, vendor 311 (Microsoft).
const (
	radiusVendorMicrosoft = 311
	radiusVendorTypeMPPE  = 16 // MS-MPPE-Send-Key
	radiusVendorTypeMPPE2 = 17 // MS-MPPE-Recv-Key
)

// Some NAS stacks (and esp32sim's native RadiusClient in
// esp-soc/src/wifi/radius.rs) carry the same keys as flat top-level
// attributes 16/17 instead of type-26 VSAs. Both spellings are accepted
// and unwrapped; see unwrapMPPEKey.

const (
	radiusEAPCodeResponse = 2
	radiusEAPCodeSuccess  = 3
	radiusEAPCodeFailure  = 4
	radiusEAPTypeIdentity = 1
)

const (
	radiusHeaderLen   = 20
	radiusMaxPacket   = 4096
	radiusMaxEAPLen   = 2048
	radiusAttrMaxData = 253 // 255 max attribute length minus 2 header bytes
)

// Retransmission policy, mirroring the engine's native RADIUS client
// (2 s, five tries). Variables (not constants) so tests can shrink them.
var (
	radiusRequestTimeout = 2 * time.Second
	radiusMaxTries       = 5
)

// --- configuration ---

func radiusServerAddrFromEnv() string {
	if v := os.Getenv("RADIUS_ADDR"); v != "" {
		return v
	}
	return "127.0.0.1:1812"
}

var radiusDefaultSecretWarnOnce sync.Once

// radiusSecretFor resolves the shared secret: query, then env, then the
// documented local-development default (with one loud warning).
func radiusSecretFor(querySecret string) []byte {
	if querySecret != "" {
		return []byte(querySecret)
	}
	if v := os.Getenv("RADIUS_SECRET"); v != "" {
		return []byte(v)
	}
	radiusDefaultSecretWarnOnce.Do(func() {
		fmt.Printf("[RADIUS] WARNING: no RADIUS_SECRET set and no ?secret= given; using default secret %q (local development only!)\n", "testingsecret")
	})
	return []byte("testingsecret")
}

// --- PMK control frame (gateway -> frontend) ---

// pmkControlFrame renders the key-delivery message: 0x01 || key, where
// key is a 32-byte PMK or a 64-byte MSK.
func pmkControlFrame(key []byte) []byte {
	out := make([]byte, 1+len(key))
	out[0] = 0x01
	copy(out[1:], key)
	return out
}

func isPMKControlFrame(msg []byte) bool {
	return (len(msg) == 33 || len(msg) == 65) && len(msg) > 0 && msg[0] == 0x01
}

// --- EAP helpers ---

// eapIdentityUserName extracts the identity from an EAP Response/Identity
// (code 2, type 1), or "" if the packet is not one.
func eapIdentityUserName(eap []byte) string {
	if len(eap) < 5 || eap[0] != radiusEAPCodeResponse || eap[4] != radiusEAPTypeIdentity {
		return ""
	}
	n := int(binary.BigEndian.Uint16(eap[2:4]))
	if n < 5 || n > len(eap) {
		return ""
	}
	return string(bytes.TrimRight(eap[5:n], "\x00"))
}

func eapPacketID(eap []byte) byte {
	if len(eap) >= 2 {
		return eap[1]
	}
	return 0
}

// --- RADIUS packet construction ---

func radiusAttrBytes(typ byte, value []byte) []byte {
	out := make([]byte, 2+len(value))
	out[0] = typ
	out[1] = uint8(len(value) + 2)
	copy(out[2:], value)
	return out
}

func radiusMD5(parts ...[]byte) []byte {
	h := md5.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func radiusHMACMD5(secret, packet []byte) []byte {
	mac := hmac.New(md5.New, secret)
	mac.Write(packet)
	return mac.Sum(nil)
}

// buildAccessRequest builds one Access-Request for eap. userName is the
// cached identity ("" falls back to "esp32sim"), state is echoed when
// non-empty. Message-Authenticator is computed last over the packet with
// its own value zeroed (RFC 2869).
func buildAccessRequest(id byte, authenticator [16]byte, eap []byte, userName string, state []byte, secret []byte) []byte {
	if userName == "" {
		userName = "esp32sim"
	}
	var attrs []byte
	attrs = append(attrs, radiusAttrBytes(radiusAttrUserName, []byte(userName))...)
	attrs = append(attrs, radiusAttrBytes(radiusAttrNASIPAddress, net.IPv4(127, 0, 0, 1).To4())...)
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], 1)
	attrs = append(attrs, radiusAttrBytes(radiusAttrNASPort, u32[:])...)
	binary.BigEndian.PutUint32(u32[:], 19) // NAS-Port-Type: wireless-802.11
	attrs = append(attrs, radiusAttrBytes(radiusAttrNASPortType, u32[:])...)
	for len(eap) > 0 {
		n := radiusAttrMaxData
		if len(eap) < n {
			n = len(eap)
		}
		attrs = append(attrs, radiusAttrBytes(radiusAttrEAPMessage, eap[:n])...)
		eap = eap[n:]
	}
	if len(state) > 0 {
		attrs = append(attrs, radiusAttrBytes(radiusAttrState, state)...)
	}
	maAt := radiusHeaderLen + len(attrs) + 2 // offset of the MA value in the packet
	attrs = append(attrs, radiusAttrBytes(radiusAttrMessageAuthenticator, make([]byte, 16))...)

	packet := make([]byte, radiusHeaderLen+len(attrs))
	packet[0] = radiusCodeAccessRequest
	packet[1] = id
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	copy(packet[4:20], authenticator[:])
	copy(packet[radiusHeaderLen:], attrs)
	copy(packet[maAt:maAt+16], radiusHMACMD5(secret, packet))
	return packet
}

// --- MPPE key unwrap (RFC 2548) ---

// rfc2548Decrypt reverses RFC 2548 salted encryption:
// b(1)=MD5(S+R+A), b(i)=MD5(S+c(i-1)); p(i)=c(i) xor b(i).
func rfc2548Decrypt(enc, salt, requestAuth, secret []byte) []byte {
	out := make([]byte, 0, len(enc))
	var prev []byte
	for i := 0; i < len(enc); i += 16 {
		end := i + 16
		if end > len(enc) {
			end = len(enc)
		}
		var stream []byte
		if i == 0 {
			stream = radiusMD5(secret, requestAuth, salt)
		} else {
			stream = radiusMD5(secret, prev)
		}
		for j, c := range enc[i:end] {
			out = append(out, c^stream[j])
		}
		prev = enc[i:end]
	}
	return out
}

// engineMPPEDecrypt reverses the variant esp32sim's native RadiusClient
// uses (esp-soc/src/wifi/radius.rs): b(1)=MD5(S+R), b(i)=MD5(S+c(i-1)+R),
// with the salt carried but not hashed, and no Key-Length prefix.
func engineMPPEDecrypt(enc, requestAuth, secret []byte) []byte {
	out := make([]byte, 0, len(enc))
	var prev []byte
	for i := 0; i < len(enc); i += 16 {
		end := i + 16
		if end > len(enc) {
			end = len(enc)
		}
		var stream []byte
		if i == 0 {
			stream = radiusMD5(secret, requestAuth)
		} else {
			stream = radiusMD5(secret, prev, requestAuth)
		}
		for j, c := range enc[i:end] {
			out = append(out, c^stream[j])
		}
		prev = enc[i:end]
	}
	return out
}

// stripMPPEKeyLength applies the RFC 2548 plaintext shape
// [Key-Length][Key][zero padding]. It reports ok only when the length
// byte is plausible AND any padding after the key is all zero (or there
// is no padding), so random key bytes are not mistaken for structure.
func stripMPPEKeyLength(plain []byte) ([]byte, bool) {
	if len(plain) < 2 {
		return plain, false
	}
	kl := int(plain[0])
	if kl < 1 || kl > len(plain)-1 {
		return plain, false
	}
	for _, b := range plain[1+kl:] {
		if b != 0 {
			return plain, false
		}
	}
	return plain[1 : 1+kl], true
}

// unwrapMPPEKey extracts the key from one MPPE key attribute value
// (Salt || encrypted). For a genuine RFC 2548 VSA the RFC decryption and
// Key-Length prefix are authoritative. For flat attributes 16/17 the
// engine-native variant is tried, after first checking whether the RFC
// decryption yields a plausible Key-Length structure (flat attributes
// sent by an RFC-faithful server).
func unwrapMPPEKey(value, requestAuth, secret []byte, vendorSpecific bool) []byte {
	if len(value) < 3 {
		return nil
	}
	salt, enc := value[:2], value[2:]
	if vendorSpecific {
		plain := rfc2548Decrypt(enc, salt, requestAuth, secret)
		if key, ok := stripMPPEKeyLength(plain); ok {
			return key
		}
		return plain
	}
	plainRFC := rfc2548Decrypt(enc, salt, requestAuth, secret)
	if key, ok := stripMPPEKeyLength(plainRFC); ok && len(plainRFC) != 32 {
		return key
	}
	plainEngine := engineMPPEDecrypt(enc, requestAuth, secret)
	if key, ok := stripMPPEKeyLength(plainEngine); ok && len(plainEngine) != 32 {
		return key
	}
	return plainEngine
}

// assembleMSK combines the unwrapped halves the way the engine consumes
// them: Send-Key first 32 bytes are the PMK; with a Recv-Key present the
// 64-byte MSK (Send||Recv) is delivered instead. Short keys yield nil.
func assembleMSK(sendKey, recvKey []byte) []byte {
	if len(sendKey) < 32 {
		return nil
	}
	if len(recvKey) >= 32 {
		msk := make([]byte, 64)
		copy(msk[0:32], sendKey[:32])
		copy(msk[32:64], recvKey[:32])
		return msk
	}
	return append([]byte(nil), sendKey[:32]...)
}

// --- RADIUS response parsing ---

type radiusPending struct {
	id            byte
	authenticator [16]byte
	packet        []byte
	eap           []byte
	tries         int
}

type radiusParsed struct {
	code    byte
	eap     []byte
	state   []byte
	sendKey []byte
	recvKey []byte
	key     []byte // 32-byte PMK or 64-byte MSK, Access-Accept only
}

// parseRadiusResponse verifies and unwraps one response for the pending
// request: Response Authenticator (RFC 2865 §3), Message-Authenticator
// if present (RFC 2869/3579 — computed with the Request Authenticator in
// the Authenticator field), identifier match, code sanity.
func parseRadiusResponse(packet []byte, pending *radiusPending, secret []byte) (*radiusParsed, error) {
	if len(packet) < radiusHeaderLen {
		return nil, fmt.Errorf("radius: response too short (%d bytes)", len(packet))
	}
	code, id := packet[0], packet[1]
	length := int(binary.BigEndian.Uint16(packet[2:4]))
	if length < radiusHeaderLen || length > len(packet) {
		return nil, fmt.Errorf("radius: response length %d out of range (buffer %d)", length, len(packet))
	}
	if id != pending.id {
		return nil, fmt.Errorf("radius: response id %d does not match outstanding request %d (dropped)", id, pending.id)
	}
	if code != radiusCodeAccessAccept && code != radiusCodeAccessReject && code != radiusCodeAccessChallenge {
		return nil, fmt.Errorf("radius: unexpected response code %d", code)
	}
	packet = packet[:length]

	// Response Authenticator = MD5(Code|ID|Length|RequestAuth|Attrs|Secret)
	expect := radiusMD5(packet[0:4], pending.authenticator[:], packet[20:], secret)
	if subtle.ConstantTimeCompare(expect, packet[4:20]) != 1 {
		return nil, fmt.Errorf("radius: response authenticator mismatch (dropped)")
	}

	out := &radiusParsed{code: code}
	maAt := -1
	for i := radiusHeaderLen; i < len(packet); {
		if i+2 > len(packet) {
			return nil, fmt.Errorf("radius: truncated attribute at offset %d", i)
		}
		typ, alen := packet[i], int(packet[i+1])
		if alen < 2 || i+alen > len(packet) {
			return nil, fmt.Errorf("radius: malformed attribute type %d length %d at offset %d", typ, alen, i)
		}
		value := packet[i+2 : i+alen]
		switch typ {
		case radiusAttrEAPMessage:
			out.eap = append(out.eap, value...)
		case radiusAttrState:
			out.state = append([]byte(nil), value...)
		case radiusAttrMessageAuthenticator:
			if alen != 18 {
				return nil, fmt.Errorf("radius: Message-Authenticator with length %d (want 18)", alen)
			}
			maAt = i + 2
		case 16: // flat MPPE-Send-Key spelling (engine-native stacks)
			out.sendKey = unwrapMPPEKey(value, pending.authenticator[:], secret, false)
		case 17: // flat MPPE-Recv-Key spelling
			out.recvKey = unwrapMPPEKey(value, pending.authenticator[:], secret, false)
		case radiusAttrVendorSpecific:
			if len(value) >= 6 && binary.BigEndian.Uint32(value[0:4]) == radiusVendorMicrosoft {
				// One or more Vendor-Type/Vendor-Length/Value sub-attributes.
				for j := 4; j+2 <= len(value); {
					vt, vl := value[j], int(value[j+1])
					if vl < 2 || j+vl > len(value) {
						break
					}
					sub := value[j+2 : j+vl]
					switch vt {
					case radiusVendorTypeMPPE:
						out.sendKey = unwrapMPPEKey(sub, pending.authenticator[:], secret, true)
					case radiusVendorTypeMPPE2:
						out.recvKey = unwrapMPPEKey(sub, pending.authenticator[:], secret, true)
					}
					j += vl
				}
			}
		}
		i += alen
	}

	if maAt >= 0 {
		probe := append([]byte(nil), packet...)
		copy(probe[4:20], pending.authenticator[:])
		for k := 0; k < 16; k++ {
			probe[maAt+k] = 0
		}
		if subtle.ConstantTimeCompare(radiusHMACMD5(secret, probe), packet[maAt:maAt+16]) != 1 {
			return nil, fmt.Errorf("radius: message authenticator mismatch (dropped)")
		}
	}

	if code == radiusCodeAccessAccept {
		out.key = assembleMSK(out.sendKey, out.recvKey)
	}
	return out, nil
}

// --- per-room session ---

type radiusRoomClient struct {
	Conn       *websocket.Conn
	WriteMutex sync.Mutex
}

func (c *radiusRoomClient) writeBinary(msg []byte) {
	c.WriteMutex.Lock()
	defer c.WriteMutex.Unlock()
	_ = c.Conn.WriteMessage(websocket.BinaryMessage, msg)
}

type radiusRoom struct {
	sessionID  string
	secret     []byte
	serverAddr string
	udp        *net.UDPConn

	mu    sync.Mutex
	owner *radiusRoomClient

	eapQ  chan []byte
	respQ chan []byte
	done  chan struct{}
	once  sync.Once

	// Manager-goroutine-owned auth state.
	identifier byte
	userName   string
	state      []byte
	lastEAPID  byte
}

var (
	radiusRoomsMutex sync.Mutex
	radiusRooms      = make(map[string]*radiusRoom)
)

func (room *radiusRoom) close() {
	room.once.Do(func() {
		close(room.done)
		if room.udp != nil {
			_ = room.udp.Close()
		}
	})
}

func (room *radiusRoom) writeToOwner(msg []byte) {
	room.mu.Lock()
	owner := room.owner
	room.mu.Unlock()
	if owner == nil {
		fmt.Printf("[RADIUS] room %s: no owner to deliver %d bytes to\n", room.sessionID, len(msg))
		return
	}
	owner.writeBinary(msg)
}

// udpReadLoop forwards verified-source (DialUDP-connected) packets to the
// manager. Source filtering is the kernel's job on a connected UDP socket.
func (room *radiusRoom) udpReadLoop() {
	buf := make([]byte, radiusMaxPacket)
	for {
		n, _, err := room.udp.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-room.done:
				return
			default:
			}
			fmt.Printf("[RADIUS] room %s: UDP read failed: %v\n", room.sessionID, err)
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		select {
		case room.respQ <- pkt:
		case <-room.done:
			return
		}
	}
}

// run is the per-room auth manager: single outstanding Access-Request,
// FIFO queue for further EAP packets, retransmit/timeout with EAP-Failure.
func (room *radiusRoom) run() {
	var queue [][]byte
	var pending *radiusPending

	var timer *time.Timer
	var timerC <-chan time.Time
	stopTimer := func() {
		if timer != nil {
			timer.Stop()
			timer = nil
			timerC = nil
		}
	}
	startTimer := func() {
		stopTimer()
		timer = time.NewTimer(radiusRequestTimeout)
		timerC = timer.C
	}
	defer stopTimer()

	sendNext := func() {
		for pending == nil && len(queue) > 0 {
			eap := queue[0]
			queue = queue[1:]
			room.lastEAPID = eapPacketID(eap)
			if id := eapIdentityUserName(eap); id != "" {
				room.userName = id
			}
			if room.udp == nil {
				fmt.Printf("[RADIUS] room %s: no UDP socket to %s; sending EAP-Failure\n", room.sessionID, room.serverAddr)
				room.writeToOwner([]byte{radiusEAPCodeFailure, room.lastEAPID, 0, 4})
				room.state = nil
				room.userName = ""
				continue
			}
			var auth [16]byte
			if _, err := rand.Read(auth[:]); err != nil {
				fmt.Printf("[RADIUS] room %s: entropy failure: %v\n", room.sessionID, err)
				return
			}
			id := room.identifier
			room.identifier++
			packet := buildAccessRequest(id, auth, eap, room.userName, room.state, room.secret)
			p := &radiusPending{id: id, authenticator: auth, packet: packet, eap: eap, tries: 1}
			if _, err := room.udp.Write(packet); err != nil {
				fmt.Printf("[RADIUS] room %s: Access-Request send failed: %v\n", room.sessionID, err)
				room.writeToOwner([]byte{radiusEAPCodeFailure, room.lastEAPID, 0, 4})
				room.state = nil
				room.userName = ""
				continue
			}
			pending = p
			startTimer()
		}
	}

	for {
		select {
		case <-room.done:
			return

		case eap := <-room.eapQ:
			if len(eap) >= 2 {
				room.lastEAPID = eapPacketID(eap)
			}
			queue = append(queue, eap)
			if pending == nil {
				sendNext()
			}

		case packet := <-room.respQ:
			if pending == nil {
				fmt.Printf("[RADIUS] room %s: unsolicited response dropped\n", room.sessionID)
				continue
			}
			parsed, err := parseRadiusResponse(packet, pending, room.secret)
			if err != nil {
				fmt.Printf("[RADIUS] room %s: %v\n", room.sessionID, err)
				continue // keep waiting for a valid answer / the retransmit timer
			}
			pendEAPID := eapPacketID(pending.eap)
			pending = nil
			stopTimer()
			room.state = parsed.state
			switch parsed.code {
			case radiusCodeAccessChallenge:
				if len(parsed.eap) > 0 {
					room.writeToOwner(parsed.eap)
				} else {
					fmt.Printf("[RADIUS] room %s: Access-Challenge without EAP payload\n", room.sessionID)
				}
			case radiusCodeAccessAccept:
				// EAP first (relay verbatim, or synthesize Success with
				// the id of the last request), then the key frame.
				if len(parsed.eap) > 0 {
					room.writeToOwner(parsed.eap)
				} else {
					room.writeToOwner([]byte{radiusEAPCodeSuccess, pendEAPID, 0, 4})
				}
				if parsed.key != nil {
					room.writeToOwner(pmkControlFrame(parsed.key))
				} else {
					fmt.Printf("[RADIUS] room %s: Access-Accept without usable MPPE keys: no PMK delivered\n", room.sessionID)
				}
				room.state = nil // conversation complete
			case radiusCodeAccessReject:
				if len(parsed.eap) > 0 {
					room.writeToOwner(parsed.eap)
				} else {
					room.writeToOwner([]byte{radiusEAPCodeFailure, pendEAPID, 0, 4})
				}
				room.state = nil
				room.userName = ""
			}
			if pending == nil && len(queue) > 0 {
				sendNext()
			}

		case <-timerC:
			if pending == nil {
				continue
			}
			if pending.tries >= radiusMaxTries || radiusMaxTries <= 0 {
				fmt.Printf("[RADIUS] room %s: Access-Request id %d timed out after %d tries; EAP-Failure\n", room.sessionID, pending.id, pending.tries)
				room.writeToOwner([]byte{radiusEAPCodeFailure, eapPacketID(pending.eap), 0, 4})
				pending = nil
				room.state = nil
				room.userName = ""
				if len(queue) > 0 {
					sendNext()
				}
			} else {
				pending.tries++
				if room.udp != nil {
					if _, err := room.udp.Write(pending.packet); err != nil {
						fmt.Printf("[RADIUS] room %s: retransmit failed: %v\n", room.sessionID, err)
					}
				}
				startTimer()
			}
		}
	}
}

// handleRadiusGateway serves one room session. See the file header for
// the exact wire contract.
func handleRadiusGateway(w http.ResponseWriter, r *http.Request) {
	sessionID := r.URL.Query().Get("sessionId")
	if sessionID == "" {
		sessionID = "default"
	}
	secret := radiusSecretFor(r.URL.Query().Get("secret"))

	wsConn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		fmt.Printf("[RADIUS] WS upgrade error: %v\n", err)
		return
	}
	client := &radiusRoomClient{Conn: wsConn}

	radiusRoomsMutex.Lock()
	room, exists := radiusRooms[sessionID]
	if !exists {
		room = &radiusRoom{
			sessionID:  sessionID,
			secret:     secret,
			serverAddr: radiusServerAddrFromEnv(),
			eapQ:       make(chan []byte, 16),
			respQ:      make(chan []byte, 16),
			done:       make(chan struct{}),
		}
		if remote, err := net.ResolveUDPAddr("udp", room.serverAddr); err != nil {
			fmt.Printf("[RADIUS] room %s: cannot resolve RADIUS server %q: %v (EAP will fail)\n", sessionID, room.serverAddr, err)
		} else if conn, err := net.DialUDP("udp", nil, remote); err != nil {
			fmt.Printf("[RADIUS] room %s: cannot open UDP socket to %s: %v (EAP will fail)\n", sessionID, room.serverAddr, err)
		} else {
			room.udp = conn
			go room.udpReadLoop()
		}
		radiusRooms[sessionID] = room
		go room.run()
		fmt.Printf("[RADIUS] Created room %s (server %s)\n", sessionID, room.serverAddr)
	}
	room.mu.Lock()
	isOwner := room.owner == nil
	if isOwner {
		room.owner = client
	}
	room.mu.Unlock()
	radiusRoomsMutex.Unlock()

	if isOwner {
		fmt.Printf("[RADIUS] Client is room owner %s\n", sessionID)
	} else {
		fmt.Printf("[RADIUS] Client joined room %s as non-owner (answers go to the owner only)\n", sessionID)
	}

	defer func() {
		wsConn.Close()
		if isOwner {
			room.mu.Lock()
			if room.owner == client {
				room.owner = nil
			}
			room.mu.Unlock()
			radiusRoomsMutex.Lock()
			if radiusRooms[sessionID] == room {
				delete(radiusRooms, sessionID)
			}
			radiusRoomsMutex.Unlock()
			room.close()
			fmt.Printf("[RADIUS] Room %s closed (owner left)\n", sessionID)
		}
	}()

	for {
		messageType, msg, err := wsConn.ReadMessage()
		if err != nil {
			return
		}
		if messageType != websocket.BinaryMessage {
			continue
		}
		if isPMKControlFrame(msg) {
			fmt.Printf("[RADIUS] room %s: ignoring inbound 0x01 PMK control frame (key delivery is gateway->frontend only)\n", sessionID)
			continue
		}
		room.mu.Lock()
		ownerNow := room.owner
		room.mu.Unlock()
		if ownerNow != client {
			fmt.Printf("[RADIUS] room %s: ignoring EAP from non-owner client\n", sessionID)
			continue
		}
		// One complete EAP packet: validate its length field when present.
		if len(msg) < 4 || len(msg) > radiusMaxEAPLen {
			fmt.Printf("[RADIUS] room %s: dropping EAP packet of %d bytes (want 4..%d)\n", sessionID, len(msg), radiusMaxEAPLen)
			continue
		}
		if declared := int(binary.BigEndian.Uint16(msg[2:4])); declared < 4 || declared > len(msg) {
			fmt.Printf("[RADIUS] room %s: dropping EAP packet with declared length %d (buffer %d)\n", sessionID, declared, len(msg))
			continue
		} else if declared < len(msg) {
			msg = msg[:declared]
		}
		eap := append([]byte(nil), msg...)
		select {
		case room.eapQ <- eap:
		case <-room.done:
		default:
			fmt.Printf("[RADIUS] room %s: EAP queue full; dropping packet\n", sessionID)
		}
	}
}
