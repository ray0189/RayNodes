//go:build !linux

package probe

import (
	"context"
	"errors"
	"net"
	"time"
)

func ping(context.Context, net.IP, int, time.Duration) ([]float64, error) {
	return nil, errors.New("ping checks require Linux")
}
