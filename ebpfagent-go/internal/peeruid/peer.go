//go:build linux || darwin

// Package peeruid reads the peer identity of a connected local socket.
package peeruid

import "net"

func Read(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var sockErr error
	if err = raw.Control(func(fd uintptr) { uid, sockErr = readUID(int(fd)) }); err != nil {
		return 0, err
	}
	return uid, sockErr
}
