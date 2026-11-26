package portscan

import (
	"errors"
	"slices"
	"testing"
)

func TestPortSetExpand(t *testing.T) {
	tests := []struct {
		name string
		set  PortSet
		want []uint16
		err  error
	}{
		{
			name: "single ports",
			set:  Ports(80, 443),
			want: []uint16{80, 443},
		},
		{
			name: "range",
			set:  Range(1, 3),
			want: []uint16{1, 2, 3},
		},
		{
			name: "combined ranges and ports",
			set:  Range(1, 3).Add(Range(10, 11)).Add(Ports(80, 443)),
			want: []uint16{1, 2, 3, 10, 11, 80, 443},
		},
		{
			name: "duplicates removed",
			set:  Ports(80, 443, 80),
			want: []uint16{80, 443},
		},
		{
			name: "maximum port",
			set:  Ports(65535),
			want: []uint16{65535},
		},
		{
			name: "empty ports",
			set:  Ports(),
			err:  ErrNoPorts,
		},
		{
			name: "port zero",
			set:  Ports(0),
			err:  ErrInvalidPort,
		},
		{
			name: "port above maximum",
			set:  Ports(65536),
			err:  ErrInvalidPort,
		},
		{
			name: "reversed range",
			set:  Range(1000, 1),
			err:  ErrInvalidRange,
		},
		{
			name: "range ending above maximum",
			set:  Range(65534, 65536),
			err:  ErrInvalidPort,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.set.expand()

			if !errors.Is(err, tt.err) {
				t.Fatalf("expand() error = %v, want %v", err, tt.err)
			}

			if !slices.Equal(got, tt.want) {
				t.Fatalf("ports = %v, want %v", got, tt.want)
			}
		})
	}
}
