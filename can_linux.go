//go:build linux

package main

// Linux SocketCAN implementation: a PF_CAN / SOCK_RAW / CAN_RAW socket
// bound to one interface (CAN_IFACE, e.g. vcan0). golang.org/x/sys/unix
// is already in go.mod (indirect via the other dependencies); no new
// module edges are introduced.

import (
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// CAN_RAW socket options (linux/can/raw.h enum order). x/sys/unix has
// SOL_CAN_RAW but not the per-protocol option numbers.
const (
	canRawLoopback    = 3 // CAN_RAW_LOOPBACK
	canRawRecvOwnMsgs = 4 // CAN_RAW_RECV_OWN_MSGS (default off)
	canRawFDFrames    = 5 // CAN_RAW_FD_FRAMES
)

type linuxSocketCAN struct {
	fd        int
	iface     string
	fdEnabled bool
}

func openSocketCAN(iface string) (socketCANConn, error) {
	ifaceObj, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("CAN_IFACE %q: %w", iface, err)
	}
	fd, err := unix.Socket(unix.AF_CAN, unix.SOCK_RAW, unix.CAN_RAW)
	if err != nil {
		return nil, fmt.Errorf("socket(AF_CAN, CAN_RAW): %w", err)
	}
	fail := func(err error) (socketCANConn, error) {
		_ = unix.Close(fd)
		return nil, err
	}
	// Keep our own transmissions from being read back and rebroadcast
	// into the room (echo loop / duplicates). Other senders on the same
	// interface are unaffected. Best-effort: failure only risks echoes.
	_ = unix.SetsockoptInt(fd, unix.SOL_CAN_RAW, canRawLoopback, 0)
	_ = unix.SetsockoptInt(fd, unix.SOL_CAN_RAW, canRawRecvOwnMsgs, 0)

	// Enable CAN FD mixed mode where the kernel supports it. Failure is
	// not fatal: classic frames still bridge, FD frames are dropped
	// with a log line by the translation layer.
	fdEnabled := unix.SetsockoptInt(fd, unix.SOL_CAN_RAW, canRawFDFrames, 1) == nil

	if err := unix.Bind(fd, &unix.SockaddrCAN{Ifindex: ifaceObj.Index}); err != nil {
		return fail(fmt.Errorf("bind to %q: %w", iface, err))
	}
	return &linuxSocketCAN{fd: fd, iface: iface, fdEnabled: fdEnabled}, nil
}

func (c *linuxSocketCAN) FDEnabled() bool { return c.fdEnabled }
func (c *linuxSocketCAN) Iface() string   { return c.iface }

func (c *linuxSocketCAN) WriteFrame(raw []byte) error {
	for len(raw) > 0 {
		n, err := unix.Write(c.fd, raw)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		raw = raw[n:]
	}
	return nil
}

func (c *linuxSocketCAN) ReadFrame(buf []byte) (int, error) {
	for {
		n, err := unix.Read(c.fd, buf)
		if err == syscall.EINTR {
			continue
		}
		return n, err
	}
}

func (c *linuxSocketCAN) Close() error { return unix.Close(c.fd) }
