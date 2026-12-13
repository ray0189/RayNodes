//go:build linux

package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

// ping sends count ICMP echoes over an unprivileged ICMP datagram socket
// (no root or CAP_NET_RAW; needs net.ipv4.ping_group_range to include the
// process group, which Docker and most distributions allow). Returns RTTs in
// ms, -1 for lost packets.
func ping(ctx context.Context, ip net.IP, count int, gap time.Duration) ([]float64, error) {
	v4 := ip.To4() != nil
	family, proto, echo := syscall.AF_INET, syscall.IPPROTO_ICMP, byte(8)
	if !v4 {
		family, proto, echo = syscall.AF_INET6, syscall.IPPROTO_ICMPV6, 128
	}
	fd, err := syscall.Socket(family, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, proto)
	if err != nil {
		if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return nil, errors.New("ICMP not permitted on this host (net.ipv4.ping_group_range); use a TCP monitor")
		}
		return nil, fmt.Errorf("ICMP socket: %v", err)
	}
	f := os.NewFile(uintptr(fd), "icmp")
	pc, err := net.FilePacketConn(f)
	f.Close()
	if err != nil {
		return nil, err
	}
	defer pc.Close()
	dst := &net.UDPAddr{IP: ip}
	out := make([]float64, count)
	sent := make([]time.Time, count)
	for i := range out {
		out[i] = -1
	}
	var mu sync.Mutex
	done := make(chan struct{})
	go func() { // receiver
		defer close(done)
		buf := make([]byte, 1500)
		for {
			if dl, ok := ctx.Deadline(); ok {
				pc.SetReadDeadline(dl)
			}
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 8 || buf[0] != map[bool]byte{true: 0, false: 129}[v4] {
				continue
			}
			seq := int(binary.BigEndian.Uint16(buf[6:8]))
			mu.Lock()
			if seq < count && !sent[seq].IsZero() && out[seq] < 0 {
				out[seq] = float64(time.Since(sent[seq]).Microseconds()) / 1000
			}
			mu.Unlock()
		}
	}()
	for i := 0; i < count; i++ {
		msg := make([]byte, 16)
		msg[0] = echo
		binary.BigEndian.PutUint16(msg[6:8], uint16(i)) // kernel sets the id
		copy(msg[8:], "raynodes")
		if v4 {
			binary.BigEndian.PutUint16(msg[2:4], checksum(msg))
		}
		mu.Lock()
		sent[i] = time.Now()
		mu.Unlock()
		if _, err := pc.WriteTo(msg, dst); err != nil {
			return nil, fmt.Errorf("send: %v", err)
		}
		select {
		case <-ctx.Done():
			i = count
		case <-time.After(gap):
		}
	}
	// wait up to 1 s for stragglers, bounded by ctx
	wait := time.NewTimer(time.Second)
	defer wait.Stop()
	select {
	case <-wait.C:
	case <-ctx.Done():
	case <-done:
	}
	pc.Close()
	<-done
	return out, nil
}

func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}
