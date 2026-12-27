package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestBLERoomBroadcastsH4WithoutSelfEcho(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(handleBLEGateway))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/ble-gateway?sessionId=test-room-1"
	c1, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	defer c1.Close()

	c2, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer c2.Close()

	// H4 LE Advertising Report frame
	frame := []byte{0x04, 0x3e, 0x05, 0x02, 0x01, 0x00, 0x00, 0xc8}
	if err := c1.WriteMessage(websocket.BinaryMessage, frame); err != nil {
		t.Fatalf("c1 write: %v", err)
	}

	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	mt, got, err := c2.ReadMessage()
	if err != nil {
		t.Fatalf("c2 read: %v", err)
	}
	if mt != websocket.BinaryMessage {
		t.Fatalf("expected binary message, got %d", mt)
	}
	if string(got) != string(frame) {
		t.Fatalf("mismatch: got %x want %x", got, frame)
	}

	// Ensure c1 does NOT receive its own echoed frame
	_ = c1.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if _, _, err := c1.ReadMessage(); err == nil {
		t.Fatalf("expected no self-echo on c1")
	}
}

func TestBLEGatewayTCPProxyRelaysBidirectionalH4(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:9544")
	if err != nil {
		t.Skipf("port 9544 already in use: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 256)
		n, err := conn.Read(buf)
		if err != nil || n == 0 {
			return
		}
		// Reply with HCI Command Complete for HCI_RESET (0x0C03)
		_, _ = conn.Write([]byte{0x04, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00})
	}()

	srv := httptest.NewServer(http.HandlerFunc(handleBLEGateway))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/ble-gateway"
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial gateway: %v", err)
	}
	defer ws.Close()

	if err := ws.WriteMessage(websocket.BinaryMessage, []byte{0x01, 0x03, 0x0c, 0x00}); err != nil {
		t.Fatalf("ws write: %v", err)
	}
	_ = ws.SetReadDeadline(time.Now().Add(2 * time.Second))
	mt, got, err := ws.ReadMessage()
	if err != nil {
		t.Fatalf("ws read: %v", err)
	}
	if mt != websocket.BinaryMessage {
		t.Fatalf("expected binary frame, got %d", mt)
	}
	want := []byte{0x04, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00}
	if string(got) != string(want) {
		t.Fatalf("got %x want %x", got, want)
	}
}
