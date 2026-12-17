//go:build linux

package main

import (
	"fmt"
	"net"
	"syscall"
)

// verifyUnixPeerUID checks that the connected Unix-domain socket peer runs
// under expectedUID using Linux SO_PEERCRED.
func verifyUnixPeerUID(conn *net.UnixConn, expectedUID int) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("syscall conn: %w", err)
	}
	var ucred *syscall.Ucred
	var callErr error
	ctrlErr := raw.Control(func(fd uintptr) {
		ucred, callErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	if callErr != nil {
		return fmt.Errorf("SO_PEERCRED failed: %w", callErr)
	}
	if int(ucred.Uid) != expectedUID {
		return fmt.Errorf("peer uid %d does not match expected uid %d", ucred.Uid, expectedUID)
	}
	return nil
}
