//go:build !linux

package main

import "fmt"

// SocketCAN is Linux-only; other platforms run the CAN room broadcast
// without the host-bus bridge (CAN_IFACE is ignored there, with the
// usual "continuing room-only" log from startSocketCANBridge).
func openSocketCAN(iface string) (socketCANConn, error) {
	return nil, fmt.Errorf("SocketCAN is not supported on this OS (iface %q)", iface)
}
