//go:build !linux

package agentcore

import (
	"errors"
	"net"
)

func peerUID(net.Conn) (int, error) { return -1, errors.New("peer credentials unsupported on this OS") }
