package portscan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

const (
	defaultConc        = 100
	defaultConnTimeout = time.Second
)

var (
	ErrInvalidOption  = errors.New("invalid option")
	errNotInitialized = errors.New("scanner must be created (with New)")
)

type State string

const (
	StateOpen        State = "open"
	StateClosed      State = "closed"
	StateTimeout     State = "timeout"
	StateUnreachable State = "unreachable"
	StateCanceled    State = "canceled"
	StateError       State = "error"
)

type Result struct {
	Host     string
	IP       net.IP
	Port     uint16
	State    State
	Duration time.Duration
	Err      error
}

type config struct {
	conc        int
	connTimeout time.Duration
}

type Option func(*config)

func WithConcurrency(n int) Option {
	return func(c *config) {
		c.conc = n
	}
}

func WithConnectTimeout(d time.Duration) Option {
	return func(c *config) {
		c.connTimeout = d
	}
}

type Scanner struct {
	cfg    config
	lookup lookupFunc
}

func New(opts ...Option) (*Scanner, error) {
	cfg := config{
		conc:        defaultConc,
		connTimeout: defaultConnTimeout,
	}

	for _, opt := range opts {
		opt(&cfg)
	}

	if cfg.conc < 1 {
		return nil, fmt.Errorf("%w: concurrency must be at least 1, got %d", ErrInvalidOption, cfg.conc)
	}
	if cfg.connTimeout <= 0 {
		return nil, fmt.Errorf("%w: connect timeout must be positive, got %s", ErrInvalidOption, cfg.connTimeout)
	}

	return &Scanner{cfg: cfg, lookup: net.DefaultResolver.LookupIPAddr}, nil
}

type job struct {
	target target
	port   uint16
}

func (s *Scanner) Scan(ctx context.Context, hosts []string, ports PortSet) (<-chan Result, error) {
	if s == nil || s.lookup == nil {
		return nil, errNotInitialized
	}

	portList, err := ports.expand()
	if err != nil {
		return nil, err
	}
	targets, err := resolveTargets(ctx, hosts, s.lookup)
	if err != nil {
		return nil, err
	}

	jobs := make(chan job)
	out := make(chan Result)
	workers := s.cfg.conc
	totalJobs := len(targets) * len(portList)

	if totalJobs < workers {
		workers = totalJobs
	}

	go func() {
		defer close(jobs)
		for _, t := range targets {
			for _, p := range portList {
				select {
				case jobs <- job{target: t, port: p}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(workers)

	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				res := s.runJob(ctx, j)
				select {
				case out <- res:
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	go func() {
		wg.Wait()
		close(out)
	}()

	return out, nil
}

func (s *Scanner) runJob(ctx context.Context, j job) Result {
	if j.target.err != nil {
		return Result{
			Host:  j.target.host,
			Port:  j.port,
			State: StateError,
			Err:   j.target.err,
		}
	}
	return probe(ctx, j.target.host, j.target.ip, j.port, s.cfg.connTimeout)
}
