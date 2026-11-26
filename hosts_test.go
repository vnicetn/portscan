package portscan

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
)

func lookupFromMap(records map[string][]string) lookupFunc {
	return func(_ context.Context, host string) ([]net.IPAddr, error) {
		values, ok := records[host]
		if !ok {
			return nil, &net.DNSError{
				Err:        "no such host",
				Name:       host,
				IsNotFound: true,
			}
		}

		addrs := make([]net.IPAddr, 0, len(values))
		for _, value := range values {
			addrs = append(addrs, net.IPAddr{
				IP: net.ParseIP(value),
			})
		}
		return addrs, nil
	}
}

func targetSummary(targets []target) []string {
	result := make([]string, 0, len(targets))
	for _, item := range targets {
		if item.err != nil {
			result = append(result, item.host+" ERR")
			continue
		}
		result = append(result, item.host+" "+item.ip.String())
	}
	return result
}

func TestResolveTargets(t *testing.T) {
	lookup := lookupFromMap(map[string][]string{
		"multi.test": {"10.0.0.1", "10.0.0.2"},
	})

	tests := []struct {
		name  string
		hosts []string
		want  []string
	}{
		{
			name:  "IPv4",
			hosts: []string{"192.0.2.10"},
			want:  []string{"192.0.2.10 192.0.2.10"},
		},
		{
			name:  "IPv6",
			hosts: []string{"::1"},
			want:  []string{"::1 ::1"},
		},
		{
			name:  "DNS with multiple IPs",
			hosts: []string{"multi.test"},
			want: []string{
				"multi.test 10.0.0.1",
				"multi.test 10.0.0.2",
			},
		},
		{
			name:  "duplicate targets",
			hosts: []string{"192.0.2.10", "192.0.2.10"},
			want:  []string{"192.0.2.10 192.0.2.10"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveTargets(
				context.Background(),
				tt.hosts,
				lookup,
			)
			if err != nil {
				t.Fatalf("resolveTargets() error = %v", err)
			}

			if summary := targetSummary(got); !reflect.DeepEqual(summary, tt.want) {
				t.Fatalf("targets = %v, want %v", summary, tt.want)
			}
		})
	}
}

func TestResolveTargetsInvalidInput(t *testing.T) {
	tests := []struct {
		name  string
		hosts []string
		want  error
	}{
		{
			name:  "empty host list",
			hosts: nil,
			want:  ErrNoHost,
		},
		{
			name:  "empty host",
			hosts: []string{""},
			want:  ErrInvalidHost,
		},
		{
			name:  "malformed IPv4 address",
			hosts: []string{"999.999.999.999"},
			want:  ErrInvalidHost,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := resolveTargets(
				context.Background(),
				tt.hosts,
				lookupFromMap(nil),
			)
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestResolveTargetsUnresolvedDNS(t *testing.T) {
	targets, err := resolveTargets(
		context.Background(),
		[]string{"missing.test"},
		lookupFromMap(nil),
	)
	if err != nil {
		t.Fatalf("resolveTargets() error = %v", err)
	}

	if len(targets) != 1 || !errors.Is(targets[0].err, ErrResolve) {
		t.Fatalf("expected one target with ErrResolve, got %+v", targets)
	}
}
