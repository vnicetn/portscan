package portscan

import (
	"context"
	"errors"
	"net"
	"strconv"
	"syscall"
	"time"
)

func errToState(err error) State {
	if errors.Is(err, context.Canceled) {
		return StateCanceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return StateTimeout
	}

	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return StateTimeout
	}

	if errors.Is(err, syscall.ECONNREFUSED) {
		return StateClosed
	}
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
		return StateUnreachable
	}

	return StateError
}

func probe(ctx context.Context, host string, ip net.IP, port uint16, timeout time.Duration) Result {
	start := time.Now()
	dialer := net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if conn != nil {
		_ = conn.Close()
	}

	state := StateOpen
	if err != nil {
		state = errToState(err)
		if ctx.Err() != nil {
			state = StateCanceled
		}
	}

	return Result{
		Host:     host,
		IP:       ip,
		Port:     port,
		State:    state,
		Duration: time.Since(start),
		Err:      err,
	}
}
