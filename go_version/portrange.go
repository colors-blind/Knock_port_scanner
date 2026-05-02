// Package main 实现了一个高性能的 TCP 端口扫描工具。
//
// 本包提供了端口范围解析、并发扫描和结果聚合等功能。
// 使用 Go 原生的 goroutine 和 channel 实现高效并发，
// 使用 context 实现优雅取消。
//
// 示例：
//
//	scanner := NewScanner(&ScannerConfig{
//	    Target:      "localhost",
//	    Ports:       []int{22, 80, 443},
//	    Concurrency: 50,
//	})
//	results := scanner.Scan(ctx)
package main

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

var (
	// ErrInvalidRange 表示端口范围格式无效。
	// 当传入的端口范围字符串无法解析时返回此错误。
	ErrInvalidRange = errors.New("invalid port range")

	// ErrPortTooLarge 表示端口号超出有效范围。
	// 有效端口号范围是 1 到 65535。
	ErrPortTooLarge = errors.New("port number too large (max 65535)")
)

// ParsePortRange 解析端口范围字符串并返回排序后的端口列表。
//
// 支持的端口范围格式：
//   - 单个端口: "22"
//   - 端口范围: "1-1000"
//   - 多个端口: "22,80,443"
//   - 混合格式: "21-25,80,8080-8090"
//
// 端口号会自动去重并按升序排序。
//
// 参数:
//   - portStr: 端口范围字符串，不能为空
//
// 返回值:
//   - []int: 排序后的端口列表
//   - error: 解析错误，可能是 ErrInvalidRange 或 ErrPortTooLarge
//
// 示例:
//
//	ports, err := ParsePortRange("21-25,80,443")
//	// ports = [21, 22, 23, 24, 25, 80, 443]
func ParsePortRange(portStr string) ([]int, error) {
	// 移除首尾空白
	portStr = strings.TrimSpace(portStr)
	if portStr == "" {
		return nil, ErrInvalidRange
	}

	// 按逗号分割多个端口段
	parts := strings.Split(portStr, ",")
	// 使用 map 自动去重
	portSet := make(map[int]struct{})

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		// 检查是否是范围格式 (包含 "-")
		if strings.Contains(part, "-") {
			ports, err := parseRange(part)
			if err != nil {
				return nil, err
			}
			for _, p := range ports {
				portSet[p] = struct{}{}
			}
		} else {
			// 单个端口
			port, err := parsePort(part)
			if err != nil {
				return nil, err
			}
			portSet[port] = struct{}{}
		}
	}

	// 检查是否有有效端口
	if len(portSet) == 0 {
		return nil, ErrInvalidRange
	}

	// 转换为切片并排序
	result := make([]int, 0, len(portSet))
	for p := range portSet {
		result = append(result, p)
	}
	sort.Ints(result)

	return result, nil
}

// parseRange 解析单个端口范围段，如 "1-1000"。
//
// 这是一个内部辅助函数，不对外导出。
//
// 参数:
//   - rangeStr: 端口范围字符串，格式为 "start-end"
//
// 返回值:
//   - []int: 范围内的所有端口号
//   - error: 解析错误
func parseRange(rangeStr string) ([]int, error) {
	// 只分割一次，支持 start-end 格式
	parts := strings.SplitN(rangeStr, "-", 2)
	if len(parts) != 2 {
		return nil, ErrInvalidRange
	}

	startStr := strings.TrimSpace(parts[0])
	endStr := strings.TrimSpace(parts[1])

	// 解析起始端口
	start, err := parsePort(startStr)
	if err != nil {
		return nil, err
	}

	// 解析结束端口
	end, err := parsePort(endStr)
	if err != nil {
		return nil, err
	}

	// 验证范围有效性
	if start > end {
		return nil, ErrInvalidRange
	}

	// 生成范围内的所有端口
	result := make([]int, 0, end-start+1)
	for i := start; i <= end; i++ {
		result = append(result, i)
	}

	return result, nil
}

// parsePort 解析单个端口号字符串。
//
// 这是一个内部辅助函数，不对外导出。
// 验证端口号必须在 1 到 65535 范围内。
//
// 参数:
//   - portStr: 端口号字符串
//
// 返回值:
//   - int: 解析后的端口号
//   - error: 解析错误或范围错误
func parsePort(portStr string) (int, error) {
	// 转换为整数
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return 0, fmt.Errorf("invalid port '%s': %w", portStr, err)
	}

	// 验证端口范围
	if port < 1 || port > 65535 {
		return 0, ErrPortTooLarge
	}

	return port, nil
}

// ParsePortsOrDefault 解析端口范围，如果解析失败则返回默认端口。
//
// 此函数是 ParsePortRange 的便捷包装，当端口范围字符串为空或格式无效时，
// 返回提供的默认端口列表。只有当端口号超出范围时才返回错误。
//
// 参数:
//   - portStr: 端口范围字符串
//   - defaultPorts: 默认端口列表
//
// 返回值:
//   - []int: 解析后的端口列表或默认列表
//   - error: 只有端口号超出范围时返回错误
//
// 示例:
//
//	ports, err := ParsePortsOrDefault("", []int{22, 80, 443})
//	// 使用默认端口
func ParsePortsOrDefault(portStr string, defaultPorts []int) ([]int, error) {
	ports, err := ParsePortRange(portStr)
	if err != nil {
		// 只有格式无效时使用默认值
		if errors.Is(err, ErrInvalidRange) {
			return defaultPorts, nil
		}
		// 其他错误（如端口超出范围）返回错误
		return nil, err
	}
	return ports, nil
}
