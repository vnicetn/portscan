package portscan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
)

var (
	ErrNoHost      = errors.New("host list is empty")
	ErrInvalidHost = errors.New("invalid host")
	ErrResolve     = errors.New("resolve failed")
)

type lookupFunc func(ctx context.Context, host string) ([]net.IPAddr, error)

type target struct {
	host string
	ip   net.IP
	err  error
}

func looksLikeIPv4(host string) bool {
	if strings.Count(host, ".") != 3 {
		return false
	}

	for _, r := range host {
		if (r < '0' || r > '9') && r != '.' {
			return false
		}
	}

	return true
}

func resolveTargets(ctx context.Context, hosts []string, lookup lookupFunc) ([]target, error) {
	if len(hosts) == 0 {
		return nil, ErrNoHost
	}

	var pending []target
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		ip := net.ParseIP(h)
		if h == "" || (ip == nil && (strings.ContainsAny(h, " \t/:") || looksLikeIPv4(h))) {
			return nil, fmt.Errorf("%w: %q", ErrInvalidHost, h)
		}
		pending = append(pending, target{host: h, ip: ip})
	}

	seen := make(map[string]bool)
	var result []target
	add := func(key string, t target) {
		if !seen[key] {
			seen[key] = true
			result = append(result, t)
		}
	}

	for _, t := range pending {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if t.ip != nil {
			add(t.ip.String(), t)
			continue
		}

		addrs, err := lookup(ctx, t.host)
		if err == nil && len(addrs) == 0 {
			err = errors.New("no addresses")
		}
		if err != nil {
			failed := target{host: t.host, err: fmt.Errorf("%w: %s: %w", ErrResolve, t.host, err)}
			add(t.host, failed)
			continue
		}

		for _, a := range addrs {
			add(a.IP.String(), target{host: t.host, ip: a.IP})
		}
	}

	return result, nil
}
