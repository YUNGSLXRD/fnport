package main

import (
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"os"
	"syscall"
)

// Keep only a known operation and the numeric OS error. A net.OpError may
// contain the local address. Windows uses Winsock codes, not POSIX errno.
type udpSocketError struct {
	stage string
	code  uint32
}

func (e *udpSocketError) Error() string {
	return fmt.Sprintf("не удалось открыть UDP-сокет (этап %s, код %d)", e.stage, e.code)
}

func socketFailure(err error) *udpSocketError {
	stage := "udp_open"
	var op *os.SyscallError
	if errors.As(err, &op) {
		switch op.Syscall {
		case "bind":
			stage = "bind"
		case "IP_UNICAST_IF":
			stage = "IP_UNICAST_IF"
		}
	}
	var n syscall.Errno
	errors.As(err, &n)
	return &udpSocketError{stage: stage, code: uint32(n)}
}

func portConflict(err error) bool {
	var op *os.SyscallError
	if errors.As(err, &op) && op.Syscall != "bind" {
		return false
	}
	// WSAEADDRINUSE and WSAEACCES (including Windows reserved port ranges).
	return errors.Is(err, syscall.Errno(10048)) || errors.Is(err, syscall.Errno(10013)) ||
		errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.EACCES)
}

// Keep the probed port when possible. After collisions, let the OS pick
// a free port on the same physical interface. Never unpin a failed socket.
func openPort(port int, listen func(int, bool) (*net.UDPConn, error)) (*net.UDPConn, int, error) {
	// -1 is the preferred port. The final request uses port zero.
	const randomAttempts = 20
	for i := -1; ; i++ {
		switch {
		case i < 0:
			if port == 0 {
				continue
			}
		case i < randomAttempts:
			port = portMin + mrand.IntN(portRange)
		default:
			port = 0
		}
		c, err := listen(port, true)
		if err == nil {
			return c, c.LocalAddr().(*net.UDPAddr).Port, nil
		}
		if port == 0 || !portConflict(err) {
			return nil, 0, socketFailure(err)
		}
	}
}
