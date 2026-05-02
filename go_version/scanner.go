package main

import (
	"context"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"
)

type PortStatus int

const (
	PortUnknown PortStatus = iota
	PortOpen
	PortClosed
	PortFiltered
)

func (s PortStatus) String() string {
	switch s {
	case PortOpen:
		return "open"
	case PortClosed:
		return "closed"
	case PortFiltered:
		return "filtered (timeout)"
	default:
		return "unknown"
	}
}

type ScanResult struct {
	Port   int
	Status PortStatus
	Err    error
}

type ScannerConfig struct {
	Target      string
	Ports       []int
	Timeout     time.Duration
	Concurrency int
	Verbose     bool
}

type Scanner struct {
	config *ScannerConfig
}

func NewScanner(config *ScannerConfig) *Scanner {
	if config.Timeout == 0 {
		config.Timeout = 2 * time.Second
	}
	if config.Concurrency <= 0 {
		config.Concurrency = 50
	}
	if config.Concurrency > 1000 {
		config.Concurrency = 1000
	}
	return &Scanner{config: config}
}

func (s *Scanner) Scan(ctx context.Context) []ScanResult {
	portChan := make(chan int, s.config.Concurrency)
	resultChan := make(chan ScanResult, s.config.Concurrency)

	var wg sync.WaitGroup

	for i := 0; i < s.config.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.worker(ctx, portChan, resultChan)
		}()
	}

	go func() {
		for _, port := range s.config.Ports {
			select {
			case <-ctx.Done():
				return
			case portChan <- port:
			}
		}
		close(portChan)
	}()

	go func() {
		wg.Wait()
		close(resultChan)
	}()

	var results []ScanResult
	for result := range resultChan {
		results = append(results, result)
		if s.config.Verbose {
			fmt.Printf("port %d: %s\n", result.Port, result.Status)
		}
	}

	sort.Slice(results, func(i, j int) bool {
		return results[i].Port < results[j].Port
	})

	return results
}

func (s *Scanner) worker(ctx context.Context, portChan <-chan int, resultChan chan<- ScanResult) {
	for {
		select {
		case <-ctx.Done():
			return
		case port, ok := <-portChan:
			if !ok {
				return
			}
			result := s.scanPort(ctx, port)
			select {
			case <-ctx.Done():
				return
			case resultChan <- result:
			}
		}
	}
}

func (s *Scanner) scanPort(ctx context.Context, port int) ScanResult {
	addr := fmt.Sprintf("%s:%d", s.config.Target, port)

	dialer := &net.Dialer{
		Timeout: s.config.Timeout,
	}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			return ScanResult{Port: port, Status: PortFiltered, Err: err}
		}
		return ScanResult{Port: port, Status: PortClosed, Err: err}
	}
	defer conn.Close()

	return ScanResult{Port: port, Status: PortOpen}
}

type ScanStatistics struct {
	Total    int
	Open     int
	Closed   int
	Filtered int
}

func CalculateStatistics(results []ScanResult) ScanStatistics {
	stats := ScanStatistics{Total: len(results)}
	for _, r := range results {
		switch r.Status {
		case PortOpen:
			stats.Open++
		case PortClosed:
			stats.Closed++
		case PortFiltered:
			stats.Filtered++
		}
	}
	return stats
}

func GetOpenPorts(results []ScanResult) []int {
	var open []int
	for _, r := range results {
		if r.Status == PortOpen {
			open = append(open, r.Port)
		}
	}
	return open
}
