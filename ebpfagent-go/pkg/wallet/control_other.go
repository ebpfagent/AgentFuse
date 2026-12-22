//go:build !linux

package wallet

import (
	"errors"
	"net"
)

func verifyPeer(_ *net.UnixConn, _ uint32) error {
	return errors.New("verifying the control socket peer requires Linux")
}
