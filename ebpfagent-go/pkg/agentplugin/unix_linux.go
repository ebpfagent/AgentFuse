package agentplugin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

type UnixController struct{ Path string }

func (u UnixController) Apply(ctx context.Context, command Command) (Receipt, error) {
	var receipt Receipt
	connection, err := (&net.Dialer{}).DialContext(ctx, "unix", u.Path)
	if err != nil {
		return receipt, err
	}
	defer connection.Close()
	conn := connection.(*net.UnixConn)
	raw, err := conn.SyscallConn()
	if err != nil {
		return receipt, err
	}
	var peer *unix.Ucred
	var credentialErr error
	if err = raw.Control(func(fd uintptr) {
		peer, credentialErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return receipt, err
	}
	if credentialErr != nil || peer == nil || peer.Uid != uint32(os.Geteuid()) {
		return receipt, errors.New("agent controller peer must have the same UID")
	}
	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err = json.NewEncoder(conn).Encode(command); err != nil {
		return receipt, err
	}
	err = json.NewDecoder(io.LimitReader(conn, 16<<10)).Decode(&receipt)
	return receipt, err
}
