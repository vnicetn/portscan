package portscan

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

type timeoutError struct{}

func (timeoutError) Error() string   { return "custom timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func dialError(errno syscall.Errno) error {
	return &net.OpError{
		Op:  "dial",
		Net: "tcp",
		Err: os.NewSyscallError("connect", errno),
	}
}

func TestErrorToState(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want State
	}{
		{name: "canceled", err: context.Canceled, want: StateCanceled},
		{name: "deadline", err: context.DeadlineExceeded, want: StateTimeout},
		{name: "network timeout", err: timeoutError{}, want: StateTimeout},
		{name: "connection refused", err: dialError(syscall.ECONNREFUSED), want: StateClosed},
		{name: "network unreachable", err: dialError(syscall.ENETUNREACH), want: StateUnreachable},
		{name: "host unreachable", err: dialError(syscall.EHOSTUNREACH), want: StateUnreachable},
		{name: "other error", err: errors.New("unexpected failure"), want: StateError},
		{name: "error text is not parsed", err: errors.New("connection refused"), want: StateError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := errToState(tt.err); got != tt.want {
				t.Fatalf("errToState() = %q, want %q", got, tt.want)
			}
		})
	}
}

func listenLoopback(t *testing.T) (net.Listener, uint16) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	return listener, port
}

func TestProbeOpenAndClosed(t *testing.T) {
	listener, openPort := listenLoopback(t)
	defer listener.Close()

	openResult := probe(context.Background(), "127.0.0.1", net.ParseIP("127.0.0.1"), openPort, time.Second)
	if openResult.State != StateOpen || openResult.Err != nil {
		t.Fatalf("open port result = %+v", openResult)
	}
	if openResult.Host != "127.0.0.1" || openResult.Port != openPort || !openResult.IP.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("result fields were not populated: %+v", openResult)
	}
	if openResult.Duration <= 0 {
		t.Errorf("Duration = %s, want a positive duration", openResult.Duration)
	}

	closedListener, closedPort := listenLoopback(t)
	if err := closedListener.Close(); err != nil {
		t.Fatal(err)
	}

	closedResult := probe(context.Background(), "127.0.0.1", net.ParseIP("127.0.0.1"), closedPort, time.Second)
	if closedResult.State != StateClosed || closedResult.Err == nil {
		t.Fatalf("closed port result = %+v, want StateClosed and an error", closedResult)
	}
}

func TestProbeIPv6(t *testing.T) {
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback is unavailable: %v", err)
	}
	defer listener.Close()

	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	result := probe(context.Background(), "::1", net.ParseIP("::1"), port, time.Second)
	if result.State != StateOpen {
		t.Fatalf("IPv6 probe state = %q, want %q (error: %v)", result.State, StateOpen, result.Err)
	}
}

func TestProbeCanceled(t *testing.T) {
	listener, port := listenLoopback(t)
	defer listener.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	result := probe(ctx, "127.0.0.1", net.ParseIP("127.0.0.1"), port, time.Second)
	if result.State != StateCanceled {
		t.Fatalf("state = %q, want %q (error: %v)", result.State, StateCanceled, result.Err)
	}
}
