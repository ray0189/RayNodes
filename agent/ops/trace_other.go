//go:build !linux

package ops

import (
	"context"
	"errors"
	"net"
	"time"
)

func tracePath(context.Context, net.IP, int, time.Duration) ([]Hop, error) {
	return nil, errors.New("path tracing requires Linux")
}
