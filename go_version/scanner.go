package main

import (
	"context"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"
)

// PortStatus 表示单个端口的扫描状态。
//
// 使用枚举常量定义端口状态，方便代码阅读和类型安全。
type PortStatus int

// 端口扫描状态常量。
//
// 端口状态基于 TCP Connect 扫描的结果：
//   - PortOpen: TCP 三次握手成功，端口开放
//   - PortClosed: 收到 RST 包，端口关闭
//   - PortFiltered: 连接超时，可能被防火墙过滤
//   - PortUnknown: 初始状态，未知
const (
	// PortUnknown 表示端口状态未知（初始状态）。
	PortUnknown PortStatus = iota

	// PortOpen 表示端口开放。
	// 当 TCP Connect 成功建立连接时返回此状态。
	PortOpen

	// PortClosed 表示端口关闭。
	// 当连接被拒绝（收到 RST 包）时返回此状态。
	PortClosed

	// PortFiltered 表示端口可能被防火墙过滤。
	// 当连接超时时返回此状态，无法确定端口是开放还是关闭。
	PortFiltered
)

// String 返回端口状态的可读字符串表示。
//
// 实现 fmt.Stringer 接口，方便打印输出。
// 返回值如 "open", "closed", "filtered (timeout)"。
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

// ScanResult 表示单个端口的扫描结果。
//
// 包含端口号、状态和可能的错误信息。
type ScanResult struct {
	// Port 是被扫描的端口号 (1-65535)。
	Port int

	// Status 是扫描结果状态。
	Status PortStatus

	// Err 是扫描过程中发生的错误（如果有）。
	// 注意：端口关闭和超时都不是错误，Err 只包含意外错误。
	Err error
}

// ScannerConfig 包含扫描器的配置参数。
//
// 创建 Scanner 前需要准备好此配置。
type ScannerConfig struct {
	// Target 是目标主机，可以是 IP 地址或主机名。
	// 例如: "localhost", "192.168.1.1", "example.com"
	Target string

	// Ports 是要扫描的端口号列表。
	// 端口号必须在 1-65535 范围内。
	// 使用 ParsePortRange 函数可以方便地从字符串解析端口范围。
	Ports []int

	// Timeout 是单个端口的连接超时时间。
	// 如果为 0，则使用默认值 2 秒。
	Timeout time.Duration

	// Concurrency 是并发扫描的 goroutine 数量。
	// 有效值范围是 1-1000。
	// 如果 <=0，则使用默认值 50。
	// 如果 >1000，则自动限制为 1000。
	Concurrency int

	// Verbose 表示是否启用详细模式。
	// 启用后，扫描过程中会实时输出每个端口的状态。
	Verbose bool
}

// Scanner 是 TCP 端口扫描器。
//
// Scanner 使用 Worker Pool 模式实现并发端口扫描。
// 它是并发安全的，可以被多个 goroutine 同时使用。
//
// 使用示例:
//
//	config := &ScannerConfig{
//	    Target:      "localhost",
//	    Ports:       []int{22, 80, 443},
//	    Concurrency: 50,
//	}
//	scanner := NewScanner(config)
//	results := scanner.Scan(ctx)
type Scanner struct {
	// config 是扫描器的配置，创建后不可修改。
	config *ScannerConfig
}

// NewScanner 创建一个新的端口扫描器。
//
// 此函数会对配置进行验证和规范化：
//   - 如果 Timeout 为 0，设置为 2 秒
//   - 如果 Concurrency <= 0，设置为 50
//   - 如果 Concurrency > 1000，限制为 1000
//
// 参数:
//   - config: 扫描器配置，不能为 nil
//
// 返回值:
//   - *Scanner: 初始化后的扫描器实例
//
// 示例:
//
//	scanner := NewScanner(&ScannerConfig{
//	    Target:      "example.com",
//	    Ports:       []int{22, 80, 443},
//	    Timeout:     2 * time.Second,
//	    Concurrency: 50,
//	})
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

// Scan 执行端口扫描并返回结果。
//
// 使用 Worker Pool 模式：
//  1. 创建指定数量的 worker goroutine
//  2. 主 goroutine 将端口发送到任务通道
//  3. worker 从通道读取端口并执行扫描
//  4. worker 将结果发送到结果通道
//  5. 主 goroutine 收集并排序结果
//
// 支持通过 context 取消扫描（如用户按 Ctrl+C）。
//
// 参数:
//   - ctx: 上下文，用于取消扫描
//
// 返回值:
//   - []ScanResult: 按端口号排序的扫描结果列表
//
// 并发模型:
//
//	                    ┌──────────────┐
//	                    │  端口任务队列  │
//	                    │  (portChan)  │
//	                    └──────┬───────┘
//	                           │
//	     ┌─────────────────┼─────────────────┐
//	     │                 │                 │
//	┌────▼────┐      ┌────▼────┐      ┌────▼────┐
//	│ Worker  │      │ Worker  │      │ Worker  │
//	│Goroutine│      │Goroutine│      │Goroutine│
//	└────┬────┘      └────┬────┘      └────┬────┘
//	     │                 │                 │
//	     └─────────────────┼─────────────────┘
//	                           │
//	                    ┌──────▼───────┐
//	                    │  结果收集器   │
//	                    │ (resultChan) │
//	                    └──────────────┘
func (s *Scanner) Scan(ctx context.Context) []ScanResult {
	// 创建任务通道和结果通道，带缓冲防止阻塞
	// 缓冲区大小等于并发数，允许一定程度的异步
	portChan := make(chan int, s.config.Concurrency)
	resultChan := make(chan ScanResult, s.config.Concurrency)

	var wg sync.WaitGroup

	// 启动 worker goroutine
	// 每个 worker 从 portChan 读取端口，执行扫描，然后发送结果到 resultChan
	for i := 0; i < s.config.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.worker(ctx, portChan, resultChan)
		}()
	}

	// 任务分发 goroutine
	// 把所有端口发送到 portChan，然后关闭通道表示任务结束
	go func() {
		for _, port := range s.config.Ports {
			select {
			case <-ctx.Done():
				// 上下文被取消，提前退出
				return
			case portChan <- port:
				// 端口已发送
			}
		}
		// 关闭任务通道，通知 worker 没有更多任务
		close(portChan)
	}()

	// 结果收集 goroutine
	// 等待所有 worker 完成，然后关闭结果通道
	go func() {
		wg.Wait()
		close(resultChan)
	}()

	// 从结果通道收集所有结果
	var results []ScanResult
	for result := range resultChan {
		results = append(results, result)
		// 如果启用详细模式，实时输出每个端口的状态
		if s.config.Verbose {
			fmt.Printf("port %d: %s\n", result.Port, result.Status)
		}
	}

	// 按端口号排序结果
	sort.Slice(results, func(i, j int) bool {
		return results[i].Port < results[j].Port
	})

	return results
}

// worker 是扫描工作协程。
//
// 从 portChan 读取端口，执行扫描，然后发送结果到 resultChan。
// 这是一个内部方法，不对外导出。
//
// 参数:
//   - ctx: 上下文，用于取消
//   - portChan: 输入端口通道
//   - resultChan: 输出结果通道
func (s *Scanner) worker(ctx context.Context, portChan <-chan int, resultChan chan<- ScanResult) {
	for {
		select {
		case <-ctx.Done():
			// 上下文被取消，退出
			return
		case port, ok := <-portChan:
			if !ok {
				// 通道已关闭，没有更多任务，退出
				return
			}
			// 扫描端口
			result := s.scanPort(ctx, port)
			// 发送结果
			select {
			case <-ctx.Done():
				return
			case resultChan <- result:
			}
		}
	}
}

// scanPort 扫描单个端口。
//
// 使用 TCP Connect 扫描方式：
//  1. 调用 net.Dialer.DialContext 尝试建立 TCP 连接
//  2. 连接成功 -> PortOpen
//  3. 连接超时 -> PortFiltered
//  4. 连接被拒绝 -> PortClosed
//
// 这是一个内部方法，不对外导出。
//
// 参数:
//   - ctx: 上下文
//   - port: 要扫描的端口号
//
// 返回值:
//   - ScanResult: 扫描结果
func (s *Scanner) scanPort(ctx context.Context, port int) ScanResult {
	// 构造目标地址: "host:port"
	addr := fmt.Sprintf("%s:%d", s.config.Target, port)

	// 创建 Dialer，配置超时
	dialer := &net.Dialer{
		Timeout: s.config.Timeout,
	}

	// 尝试建立 TCP 连接
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		// 根据错误类型判断端口状态
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			// 超时 -> 可能被防火墙过滤
			return ScanResult{Port: port, Status: PortFiltered, Err: err}
		}
		// 其他错误（如连接被拒绝）-> 端口关闭
		return ScanResult{Port: port, Status: PortClosed, Err: err}
	}
	// 确保连接被关闭
	defer conn.Close()

	// 连接成功 -> 端口开放
	return ScanResult{Port: port, Status: PortOpen}
}

// ScanStatistics 包含扫描结果的统计信息。
//
// 通过 CalculateStatistics 函数从扫描结果生成。
type ScanStatistics struct {
	// Total 是扫描的总端口数。
	Total int

	// Open 是开放端口的数量。
	Open int

	// Closed 是关闭端口的数量。
	Closed int

	// Filtered 是被过滤/超时的端口数量。
	Filtered int
}

// CalculateStatistics 计算扫描结果的统计信息。
//
// 遍历所有结果，统计各状态的端口数量。
//
// 参数:
//   - results: 扫描结果列表
//
// 返回值:
//   - ScanStatistics: 统计信息
//
// 示例:
//
//	stats := CalculateStatistics(results)
//	fmt.Printf("总计: %d, 开放: %d, 关闭: %d, 超时: %d\n",
//	    stats.Total, stats.Open, stats.Closed, stats.Filtered)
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

// GetOpenPorts 从扫描结果中提取所有开放的端口。
//
// 返回值按端口号升序排序。
//
// 参数:
//   - results: 扫描结果列表
//
// 返回值:
//   - []int: 开放端口号列表
//
// 示例:
//
//	openPorts := GetOpenPorts(results)
//	for _, port := range openPorts {
//	    fmt.Printf("  %d/tcp  OPEN\n", port)
//	}
func GetOpenPorts(results []ScanResult) []int {
	var open []int
	for _, r := range results {
		if r.Status == PortOpen {
			open = append(open, r.Port)
		}
	}
	return open
}
