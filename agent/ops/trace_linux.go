//go:build linux

package ops

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// tracePath discovers the route to ip without privileges: UDP probes with
// increasing TTL, reading ICMP "time exceeded" replies from the socket's
// error queue (IP_RECVERR), as tracepath(8) does. Each hop waits at most
// perHop; the walk stops at the target, after 5 silent hops in a row, or at max.
func tracePath(ctx context.Context, ip net.IP, max int, perHop time.Duration) ([]Hop, error) {
	v4 := ip.To4() != nil
	fam, lvl, recverr, hops := unix.AF_INET, unix.IPPROTO_IP, unix.IP_RECVERR, unix.IP_TTL
	if !v4 {
		fam, lvl, recverr, hops = unix.AF_INET6, unix.IPPROTO_IPV6, unix.IPV6_RECVERR, unix.IPV6_UNICAST_HOPS
	}
	fd, err := unix.Socket(fam, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptInt(fd, lvl, recverr, 1); err != nil {
		return nil, err
	}
	var out []Hop
	silent := 0
	buf, oob := make([]byte, 512), make([]byte, 512)
	for ttl := 1; ttl <= max; ttl++ {
		if ctx.Err() != nil {
			break
		}
		if err := unix.SetsockoptInt(fd, lvl, hops, ttl); err != nil {
			return nil, err
		}
		port := 33434 + ttl
		var sa unix.Sockaddr
		if v4 {
			a := &unix.SockaddrInet4{Port: port}
			copy(a.Addr[:], ip.To4())
			sa = a
		} else {
			a := &unix.SockaddrInet6{Port: port}
			copy(a.Addr[:], ip.To16())
			sa = a
		}
		start := time.Now()
		if err := unix.Sendto(fd, []byte("raynodes-trace"), 0, sa); err != nil && !errors.Is(err, unix.EHOSTUNREACH) && !errors.Is(err, unix.ECONNREFUSED) {
			return nil, err
		}
		h := Hop{TTL: ttl}
		reached := false
		deadline := start.Add(perHop)
		for {
			left := time.Until(deadline)
			if left <= 0 || ctx.Err() != nil {
				break
			}
			pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLERR}}
			n, err := unix.Poll(pfd, int(left/time.Millisecond)+1)
			if err != nil && !errors.Is(err, unix.EINTR) {
				return nil, err
			}
			if n <= 0 {
				continue
			}
			_, oobn, _, _, err := unix.Recvmsg(fd, buf, oob, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
			if err != nil {
				continue
			}
			addr, typ, code, ok := parseRecvErr(oob[:oobn], v4)
			if !ok {
				continue
			}
			ms := float64(time.Since(start).Microseconds()) / 1000
			h.Addr, h.Ms = addr.String(), &ms
			if v4 {
				reached = typ == 3 // destination unreachable (port unreachable at target)
			} else {
				reached = typ == 1 && code == 4
			}
			if addr.Equal(ip) {
				reached = true
			}
			break
		}
		out = append(out, h)
		if h.Addr == "" {
			silent++
		} else {
			silent = 0
		}
		if reached || silent >= 5 {
			break
		}
	}
	return out, nil
}

// parseRecvErr extracts the ICMP offender from an IP_RECVERR control message.
func parseRecvErr(oob []byte, v4 bool) (net.IP, byte, byte, bool) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, 0, 0, false
	}
	for _, m := range msgs {
		d := m.Data
		if len(d) < 16 {
			continue
		}
		origin, typ, code := d[4], d[5], d[6]
		if origin != 2 && origin != 3 { // SO_EE_ORIGIN_ICMP / ICMP6
			continue
		}
		off := d[16:]
		if v4 && len(off) >= 8 && binary.LittleEndian.Uint16(off[0:2]) == unix.AF_INET {
			return net.IP(append([]byte(nil), off[4:8]...)), typ, code, true
		}
		if !v4 && len(off) >= 24 && binary.LittleEndian.Uint16(off[0:2]) == unix.AF_INET6 {
			return net.IP(append([]byte(nil), off[8:24]...)), typ, code, true
		}
	}
	return nil, 0, 0, false
}
