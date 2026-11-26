package portscan

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

func collectResults(t *testing.T, results <-chan Result) []Result {
	t.Helper()
	var collected []Result
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()

	for {
		select {
		case result, ok := <-results:
			if !ok {
				return collected
			}
			collected = append(collected, result)
		case <-timer.C:
			t.Fatal("timed out waiting for results channel to close")
			return nil
		}
	}
}

func newTestScanner(t *testing.T, options ...Option) *Scanner {
	t.Helper()
	scanner, err := New(options...)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return scanner
}

func TestNewAppliesConnectionTimeoutOption(t *testing.T) {
	const timeout = 250 * time.Millisecond
	scanner := newTestScanner(t, WithConnectTimeout(timeout))
	if scanner.cfg.connTimeout != timeout {
		t.Fatalf("connect timeout = %s, want %s", scanner.cfg.connTimeout, timeout)
	}
}

func TestScanOpenAndClosedPorts(t *testing.T) {
	openListener, openPort := listenLoopback(t)
	defer openListener.Close()

	closedListener, closedPort := listenLoopback(t)
	if err := closedListener.Close(); err != nil {
		t.Fatal(err)
	}

	scanner := newTestScanner(t, WithConcurrency(2))
	results, err := scanner.Scan(context.Background(), []string{"127.0.0.1"}, Ports(int(openPort), int(closedPort)))
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}

	got := collectResults(t, results)
	states := make(map[uint16]State, len(got))
	for _, result := range got {
		states[result.Port] = result.State
		if result.Host != "127.0.0.1" || !result.IP.Equal(net.ParseIP("127.0.0.1")) {
			t.Errorf("unexpected result fields: %+v", result)
		}
	}

	if len(got) != 2 || states[openPort] != StateOpen || states[closedPort] != StateClosed {
		t.Fatalf("results = %+v; want open port %d and closed port %d", got, openPort, closedPort)
	}
}

func TestScanUnresolvedDNSProducesErrorResults(t *testing.T) {
	scanner := newTestScanner(t)
	scanner.lookup = lookupFromMap(nil)

	results, err := scanner.Scan(context.Background(), []string{"missing.test"}, Ports(80, 443))
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}

	got := collectResults(t, results)
	if len(got) != 2 {
		t.Fatalf("got %d results, want 2", len(got))
	}
	for _, result := range got {
		if result.State != StateError || !errors.Is(result.Err, ErrResolve) {
			t.Errorf("unexpected unresolved-host result: %+v", result)
		}
	}
}

func TestScanDeduplicatesTargetsAndPorts(t *testing.T) {
	listener, port := listenLoopback(t)
	defer listener.Close()

	scanner := newTestScanner(t)
	results, err := scanner.Scan(context.Background(),
		[]string{"127.0.0.1", "127.0.0.1"},
		Ports(int(port), int(port)),
	)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if got := collectResults(t, results); len(got) != 1 {
		t.Fatalf("got %d results, want 1", len(got))
	}
}

func TestScanDNSMultipleIPs(t *testing.T) {
	scanner := newTestScanner(t, WithConcurrency(16), WithConnectTimeout(200*time.Millisecond))
	scanner.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		addrs := make([]net.IPAddr, 0, 8)
		for i := 1; i <= 8; i++ {
			addrs = append(addrs, net.IPAddr{IP: net.ParseIP("127.0.0." + strconv.Itoa(i))})
		}
		return addrs, nil
	}

	results, err := scanner.Scan(context.Background(), []string{"multi.test"}, Range(1, 50))
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if got := collectResults(t, results); len(got) != 400 {
		t.Fatalf("got %d results, want 400 (8 IPs x 50 ports)", len(got))
	}
}

func TestScanConcurrencyLimitAndCancellation(t *testing.T) {
	const concurrency = 2
	const totalPorts = 5

	listeners := make([]net.Listener, 0, totalPorts)
	ports := make([]int, 0, totalPorts)
	accepted := make(chan struct{}, totalPorts)
	release := make(chan struct{})
	var acceptWG sync.WaitGroup

	for i := 0; i < totalPorts; i++ {
		listener, port := listenLoopback(t)
		listeners = append(listeners, listener)
		ports = append(ports, int(port))
		acceptWG.Add(1)
		go func(ln net.Listener) {
			defer acceptWG.Done()
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			accepted <- struct{}{}
			<-release
		}(listener)
	}
	defer func() {
		close(release)
		for _, listener := range listeners {
			_ = listener.Close()
		}
		acceptWG.Wait()
	}()

	scanner := newTestScanner(t, WithConcurrency(concurrency))
	ctx, cancel := context.WithCancel(context.Background())
	results, err := scanner.Scan(ctx, []string{"127.0.0.1"}, Ports(ports...))
	if err != nil {
		cancel()
		t.Fatalf("Scan() error = %v", err)
	}

	waitAccept := func() {
		t.Helper()
		select {
		case <-accepted:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatal("timed out waiting for a TCP connection")
		}
	}

	waitAccept()
	waitAccept()
	select {
	case <-accepted:
		cancel()
		t.Fatal("more jobs started than the configured concurrency")
	case <-time.After(150 * time.Millisecond):
	}

	select {
	case _, ok := <-results:
		if !ok {
			cancel()
			t.Fatal("results channel closed before cancellation")
		}
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("timed out waiting for a result")
	}
	waitAccept()

	cancel()
	select {
	case <-accepted:
		t.Fatal("a new TCP check started after context cancellation")
	case <-time.After(100 * time.Millisecond):
	}
	collectResults(t, results)
}

func TestScannerCanBeReusedConcurrently(t *testing.T) {
	listener, port := listenLoopback(t)
	defer listener.Close()

	scanner := newTestScanner(t, WithConcurrency(4))
	const scans = 4
	var wg sync.WaitGroup
	errs := make(chan error, scans)

	for i := 0; i < scans; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results, err := scanner.Scan(context.Background(), []string{"127.0.0.1"}, Ports(int(port)))
			if err != nil {
				errs <- err
				return
			}
			var got []Result
			timer := time.NewTimer(5 * time.Second)
			defer timer.Stop()
			for {
				select {
				case result, ok := <-results:
					if !ok {
						if len(got) != 1 || got[0].State != StateOpen {
							errs <- errors.New("scan did not return one open-port result")
						}
						return
					}
					got = append(got, result)
				case <-timer.C:
					errs <- errors.New("timed out waiting for scan results")
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestScanRejectsInvalidInput(t *testing.T) {
	scanner := newTestScanner(t)
	tests := []struct {
		name  string
		hosts []string
		ports PortSet
		want  error
	}{
		{name: "empty hosts", hosts: nil, ports: Ports(80), want: ErrNoHost},
		{name: "empty ports", hosts: []string{"127.0.0.1"}, ports: PortSet{}, want: ErrNoPorts},
		{name: "invalid port", hosts: []string{"127.0.0.1"}, ports: Ports(0), want: ErrInvalidPort},
		{name: "invalid host", hosts: []string{"bad host"}, ports: Ports(80), want: ErrInvalidHost},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results, err := scanner.Scan(context.Background(), tt.hosts, tt.ports)
			if !errors.Is(err, tt.want) {
				t.Fatalf("Scan() error = %v, want %v", err, tt.want)
			}
			if results != nil {
				t.Fatal("results channel must be nil when Scan returns an error")
			}
		})
	}
}
