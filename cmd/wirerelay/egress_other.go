//go:build !linux

package main

import "syscall"

func bindToInterfaceControl(iface string) func(network, address string, c syscall.RawConn) error {
	return nil
}
