package portscan

import (
	"errors"
	"fmt"
	"slices"
)

var (
	ErrNoPorts      = errors.New("port set is empty")
	ErrInvalidPort  = errors.New("invalid port")
	ErrInvalidRange = errors.New("invalid port range: start is greater than end")
)

type portRange struct {
	start int
	end   int
}

type PortSet struct {
	portRanges []portRange
}

func Range(start, end int) PortSet {
	return PortSet{portRanges: []portRange{{start: start, end: end}}}
}

func Ports(ports ...int) PortSet {
	ranges := make([]portRange, 0, len(ports))
	for _, port := range ports {
		ranges = append(ranges, portRange{start: port, end: port})
	}
	return PortSet{portRanges: ranges}
}

func (p PortSet) Add(portset PortSet) PortSet {
	newSet := make([]portRange, 0, len(p.portRanges)+len(portset.portRanges))
	newSet = append(newSet, p.portRanges...)
	newSet = append(newSet, portset.portRanges...)
	return PortSet{portRanges: newSet}
}

func (p PortSet) expand() ([]uint16, error) {
	if len(p.portRanges) == 0 {
		return nil, ErrNoPorts
	}

	ports := make(map[uint16]bool)
	for _, r := range p.portRanges {
		if r.start > r.end {
			return nil, fmt.Errorf("%d - %d: %w", r.start, r.end, ErrInvalidRange)
		}

		if r.start < 1 || r.end > 65535 {
			return nil, fmt.Errorf("%d - %d: %w", r.start, r.end, ErrInvalidPort)
		}

		for port := r.start; port <= r.end; port++ {
			ports[uint16(port)] = true
		}

	}

	result := make([]uint16, 0, len(ports))
	for port := range ports {
		result = append(result, port)
	}

	slices.Sort(result)

	return result, nil
}
