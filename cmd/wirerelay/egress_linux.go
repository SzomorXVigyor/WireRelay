//go:build linux

package main

import (
	"syscall"
)

// bindToInterfaceControl returns a net.Dialer.Control callback that pins outbound sockets
// strictly to iface (SO_BINDTODEVICE) so tunnel dials can never route out eth0.
func bindToInterfaceControl(iface string) func(network, address string, c syscall.RawConn) error {
	if iface == "" {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
		}); err != nil {
			return err
		}
		return sockErr
	}
}
