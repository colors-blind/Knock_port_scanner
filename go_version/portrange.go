package main

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

var (
	ErrInvalidRange = errors.New("invalid port range")
	ErrPortTooLarge = errors.New("port number too large (max 65535)")
)

func ParsePortRange(portStr string) ([]int, error) {
	portStr = strings.TrimSpace(portStr)
	if portStr == "" {
		return nil, ErrInvalidRange
	}

	parts := strings.Split(portStr, ",")
	portSet := make(map[int]struct{})

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		if strings.Contains(part, "-") {
			ports, err := parseRange(part)
			if err != nil {
				return nil, err
			}
			for _, p := range ports {
				portSet[p] = struct{}{}
			}
		} else {
			port, err := parsePort(part)
			if err != nil {
				return nil, err
			}
			portSet[port] = struct{}{}
		}
	}

	if len(portSet) == 0 {
		return nil, ErrInvalidRange
	}

	result := make([]int, 0, len(portSet))
	for p := range portSet {
		result = append(result, p)
	}
	sort.Ints(result)

	return result, nil
}

func parseRange(rangeStr string) ([]int, error) {
	parts := strings.SplitN(rangeStr, "-", 2)
	if len(parts) != 2 {
		return nil, ErrInvalidRange
	}

	startStr := strings.TrimSpace(parts[0])
	endStr := strings.TrimSpace(parts[1])

	start, err := parsePort(startStr)
	if err != nil {
		return nil, err
	}

	end, err := parsePort(endStr)
	if err != nil {
		return nil, err
	}

	if start > end {
		return nil, ErrInvalidRange
	}

	result := make([]int, 0, end-start+1)
	for i := start; i <= end; i++ {
		result = append(result, i)
	}

	return result, nil
}

func parsePort(portStr string) (int, error) {
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return 0, fmt.Errorf("invalid port '%s': %w", portStr, err)
	}

	if port < 1 || port > 65535 {
		return 0, ErrPortTooLarge
	}

	return port, nil
}

func ParsePortsOrDefault(portStr string, defaultPorts []int) ([]int, error) {
	ports, err := ParsePortRange(portStr)
	if err != nil {
		if errors.Is(err, ErrInvalidRange) {
			return defaultPorts, nil
		}
		return nil, err
	}
	return ports, nil
}
