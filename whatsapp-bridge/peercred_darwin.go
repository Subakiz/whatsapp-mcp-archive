//go:build darwin

package main

/*
#include <unistd.h>
*/
import "C"

import (
	"fmt"
	"net"
	"syscall"
)

// verifyUnixPeerUID checks that the connected Unix-domain socket peer runs
// under expectedUID using macOS getpeereid (backed by SOL_LOCAL/LOCAL_PEERCRED).
func verifyUnixPeerUID(conn *net.UnixConn, expectedUID int) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("syscall conn: %w", err)
	}
	var peerUID C.uid_t
	var peerGID C.gid_t
	var callErr error
	ctrlErr := raw.Control(func(fd uintptr) {
		rc, errno := C.getpeereid(C.int(fd), &peerUID, &peerGID)
		if rc != 0 {
			if errno != nil {
				callErr = errno
			} else {
				callErr = syscall.EACCES
			}
		}
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	if callErr != nil {
		return fmt.Errorf("getpeereid failed: %w", callErr)
	}
	if int(peerUID) != expectedUID {
		return fmt.Errorf("peer uid %d does not match expected uid %d", int(peerUID), expectedUID)
	}
	return nil
}
