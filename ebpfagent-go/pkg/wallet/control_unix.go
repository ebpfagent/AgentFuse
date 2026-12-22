//go:build linux || darwin

package wallet

import (
	"errors"
	"net"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/internal/peeruid"
)

func verifyPeer(conn *net.UnixConn, uid uint32) error {
	peer, err := peeruid.Read(conn)
	if err != nil {
		return err
	}
	if peer != uid {
		return errors.New("control peer UID does not match configuration")
	}
	return nil
}
