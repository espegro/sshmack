//go:build linux

package discovery

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"time"

	"syscall"
)

// CheckSupport checks whether the process can create an unprivileged ICMP socket.
func CheckSupport() error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMP)
	if err != nil {
		return fmt.Errorf("ICMP ping socket unavailable: %w (check Linux ping_group_range or privileges)", err)
	}
	return syscall.Close(fd)
}

// Ping sends one IPv4 echo request. No reply before the deadline does not mean the host is down.
func Ping(ctx context.Context, host string, timeout time.Duration) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return false, fmt.Errorf("resolve IPv4: %w", err)
	}
	var ip net.IP
	for _, candidate := range ips {
		if candidate.To4() != nil {
			ip = candidate.To4()
			break
		}
	}
	if ip == nil {
		return false, fmt.Errorf("no IPv4 address for %s", host)
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMP)
	if err != nil {
		return false, fmt.Errorf("create ICMP socket: %w", err)
	}
	defer syscall.Close(fd)
	addr := &syscall.SockaddrInet4{}
	copy(addr.Addr[:], ip)
	if err = syscall.Connect(fd, addr); err != nil {
		return false, fmt.Errorf("connect ICMP socket: %w", err)
	}
	packet := make([]byte, 16)
	packet[0] = 8
	binary.BigEndian.PutUint16(packet[6:8], 1)
	if _, err = syscall.Write(fd, packet); err != nil {
		return false, fmt.Errorf("send ICMP echo: %w", err)
	}
	buf := make([]byte, 1500)
	for {
		if ctx.Err() != nil {
			if ctx.Err() == context.DeadlineExceeded {
				return false, nil
			}
			return false, ctx.Err()
		}
		wait := 100 * time.Millisecond
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < wait {
			wait = time.Until(deadline)
		}
		if wait <= 0 {
			continue
		}
		var readfds syscall.FdSet
		bits := strconv.IntSize
		index := fd / bits
		if index >= len(readfds.Bits) {
			return false, fmt.Errorf("ICMP socket descriptor %d exceeds select limit", fd)
		}
		readfds.Bits[index] |= 1 << uint(fd%bits)
		tv := syscall.NsecToTimeval(wait.Nanoseconds())
		n, err := syscall.Select(fd+1, &readfds, nil, nil, &tv)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("wait for ICMP reply: %w", err)
		}
		if n == 0 {
			continue
		}

		count, err := syscall.Read(fd, buf)
		if err == syscall.EAGAIN || err == syscall.EINTR {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("read ICMP reply: %w", err)
		}
		if count >= 8 && buf[0] == 0 && buf[1] == 0 && binary.BigEndian.Uint16(buf[6:8]) == 1 {
			return true, nil
		}
	}
}
