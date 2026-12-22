//go:build !linux && !darwin

package wallet

import (
	"errors"
	"net"
)

func verifyPeer(_ *net.UnixConn, _ uint32) error {
	return errors.New("control socket peer verification requires Linux or macOS")
}
