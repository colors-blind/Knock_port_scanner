package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"
)

// 默认配置常量。
//
// 这些常量定义了扫描器的默认行为，
// 可以通过命令行参数覆盖。
const (
	// DefaultTimeout 是默认的连接超时时间。
	// 如果在此时限内无法建立连接，认为端口被过滤。
	DefaultTimeout = 2 * time.Second

	// DefaultConcurrency 是默认的并发扫描数量。
	// 控制同时进行的 TCP 连接尝试数量。
	DefaultConcurrency = 50

	// MaxConcurrency 是最大的并发扫描数量限制。
	// 防止过多的并发连接导致系统或网络过载。
	MaxConcurrency = 1000
)

// main 是命令行工具的入口函数。
//
// 执行流程:
//  1. 解析命令行参数
//  2. 验证参数有效性
//  3. 设置信号处理（支持 Ctrl+C 取消）
//  4. 创建并执行扫描器
//  5. 输出扫描结果
//
// 退出码:
//   - 0: 成功完成
//   - 1: 参数错误
//   - 130: 被用户中断 (Ctrl+C)
func main() {
	// 命令行参数变量
	var (
		target      string // 目标主机
		portRange   string // 端口范围字符串
		timeoutSec  int    // 超时时间（秒）
		concurrency int    // 并发数
		verbose     bool   // 详细模式
		showHelp    bool   // 显示帮助
	)

	// 定义命令行参数
	// 使用 flag 包解析，支持长选项和短选项
	flag.StringVar(&target, "target", "", "目标主机名或IP地址 (必需)")
	flag.StringVar(&target, "t", "", "目标主机名或IP地址 (简写)")

	flag.StringVar(&portRange, "ports", "", "端口范围, 例如: 22,80,443 或 1-1000 或 21-25,80,443 (必需)")
	flag.StringVar(&portRange, "p", "", "端口范围 (简写)")

	flag.IntVar(&timeoutSec, "timeout", int(DefaultTimeout.Seconds()), "超时时间(秒)")
	flag.IntVar(&timeoutSec, "T", int(DefaultTimeout.Seconds()), "超时时间(秒) (简写)")

	flag.IntVar(&concurrency, "concurrency", DefaultConcurrency, "并发数量 (默认: 50)")
	flag.IntVar(&concurrency, "N", DefaultConcurrency, "并发数量 (简写)")

	flag.BoolVar(&verbose, "verbose", false, "实时输出每个端口状态")
	flag.BoolVar(&verbose, "v", false, "实时输出 (简写)")

	flag.BoolVar(&showHelp, "help", false, "显示帮助信息")
	flag.BoolVar(&showHelp, "h", false, "显示帮助信息 (简写)")

	// 自定义帮助信息
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `Knock-Go - 高性能TCP端口扫描工具 (版本 2.0)

用法: %s [选项]

选项:
`, os.Args[0])
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, `
示例:
  # 扫描常用端口
  %s -t localhost -p 22,80,443,8080

  # 扫描端口范围
  %s -t 192.168.1.1 -p 1-1000

  # 混合格式 + 高并发
  %s -t example.com -p 21-25,80,443,8080-8090 -N 100

  # 实时输出进度
  %s -t localhost -p 1-100 -v

  # 自定义超时
  %s -t 192.168.1.1 -p 1-1000 -T 3

注意:
  - 本工具使用 TCP Connect 扫描方式，不需要 root 权限
  - 对于大规模扫描，建议适当降低并发数以避免网络拥塞
  - 目标主机可能会对端口扫描行为进行限流或封锁
`, os.Args[0], os.Args[0], os.Args[0], os.Args[0], os.Args[0])
	}

	// 解析命令行参数
	flag.Parse()

	// 显示帮助信息
	if showHelp {
		flag.Usage()
		os.Exit(0)
	}

	// 验证必需参数
	if target == "" || portRange == "" {
		fmt.Fprintln(os.Stderr, "错误: 必须指定目标主机和端口范围")
		fmt.Fprintln(os.Stderr)
		flag.Usage()
		os.Exit(1)
	}

	// 解析端口范围
	ports, err := ParsePortRange(portRange)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: 端口范围无效: %v\n", err)
		os.Exit(1)
	}

	// 验证并规范化并发数
	if concurrency <= 0 {
		concurrency = DefaultConcurrency
	}
	if concurrency > MaxConcurrency {
		concurrency = MaxConcurrency
	}

	// 验证并规范化超时时间
	if timeoutSec <= 0 {
		timeoutSec = int(DefaultTimeout.Seconds())
	}
	timeout := time.Duration(timeoutSec) * time.Second

	// 创建上下文，用于取消扫描
	// 当用户按 Ctrl+C 时，通过此上下文通知所有 goroutine 退出
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 设置信号处理
	// 捕获 SIGINT (Ctrl+C) 和 SIGTERM 信号
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	// 启动信号处理 goroutine
	// 当收到信号时，取消上下文
	go func() {
		<-sigChan
		fmt.Fprintln(os.Stderr, "\n收到中断信号，正在停止...")
		cancel()
	}()

	// 打印配置信息
	fmt.Printf("Knock-Go 2.0 [TCP端口扫描工具 - Go并发版]\n")
	fmt.Printf("目标: %s\n", target)
	fmt.Printf("端口数: %d (%s)\n", len(ports), formatPortSummary(ports))
	fmt.Printf("并发数: %d\n", concurrency)
	fmt.Printf("超时: %v\n", timeout)
	fmt.Println("按 Ctrl+C 停止")
	fmt.Println()

	// 创建扫描器配置
	config := &ScannerConfig{
		Target:      target,
		Ports:       ports,
		Timeout:     timeout,
		Concurrency: concurrency,
		Verbose:     verbose,
	}

	// 创建扫描器
	scanner := NewScanner(config)

	// 开始扫描
	if verbose {
		fmt.Println("开始扫描 (实时输出):")
	} else {
		fmt.Println("开始扫描...")
	}
	fmt.Println()

	// 记录开始时间并执行扫描
	start := time.Now()
	results := scanner.Scan(ctx)
	elapsed := time.Since(start)

	// 输出结果
	fmt.Println()
	printResults(results, elapsed)

	// 如果扫描被中断（结果数量少于端口数量），返回特殊退出码
	if len(results) < len(ports) {
		os.Exit(130)
	}
}

// formatPortSummary 将端口列表格式化为可读的摘要字符串。
//
// 将连续的端口合并为范围格式，例如:
//   [21, 22, 23, 80, 443] -> "21-23,80,443"
//
// 参数:
//   - ports: 端口号列表（会被排序）
//
// 返回值:
//   - string: 格式化的端口范围字符串
//
// 示例:
//
//	ports := []int{21, 22, 23, 80, 443, 8080, 8081}
//	summary := formatPortSummary(ports)
//	// summary = "21-23,80,443,8080-8081"
func formatPortSummary(ports []int) string {
	if len(ports) == 0 {
		return "none"
	}

	// 先排序端口
	sort.Ints(ports)
	var parts []string

	// 使用滑动窗口合并连续端口
	start := ports[0]
	prev := ports[0]

	for i := 1; i < len(ports); i++ {
		// 如果当前端口不是前一个+1，说明序列中断
		if ports[i] != prev+1 {
			if start == prev {
				// 单个端口
				parts = append(parts, fmt.Sprintf("%d", start))
			} else {
				// 端口范围
				parts = append(parts, fmt.Sprintf("%d-%d", start, prev))
			}
			start = ports[i]
		}
		prev = ports[i]
	}

	// 处理最后一组
	if start == prev {
		parts = append(parts, fmt.Sprintf("%d", start))
	} else {
		parts = append(parts, fmt.Sprintf("%d-%d", start, prev))
	}

	return strings.Join(parts, ",")
}

// printResults 格式化并输出扫描结果。
//
// 输出包括:
//  1. 开放端口列表
//  2. 被过滤/超时端口列表
//  3. 统计信息（总数、开放、关闭、超时、耗时）
//
// 参数:
//   - results: 扫描结果列表
//   - elapsed: 扫描耗时
func printResults(results []ScanResult, elapsed time.Duration) {
	// 计算统计信息
	stats := CalculateStatistics(results)
	// 获取开放端口列表
	openPorts := GetOpenPorts(results)

	fmt.Println("=== 扫描结果 ===")
	fmt.Println()

	// 输出开放端口
	if len(openPorts) > 0 {
		fmt.Printf("开放端口 (%d):\n", stats.Open)
		fmt.Println("-----------------------------------")
		for _, port := range openPorts {
			fmt.Printf("  %5d/tcp  OPEN\n", port)
		}
		fmt.Println()
	}

	// 收集并输出被过滤/超时的端口
	filteredPorts := []int{}
	for _, r := range results {
		if r.Status == PortFiltered {
			filteredPorts = append(filteredPorts, r.Port)
		}
	}

	if len(filteredPorts) > 0 {
		fmt.Printf("被过滤/超时端口 (%d):\n", stats.Filtered)
		fmt.Println("-----------------------------------")
		for _, port := range filteredPorts {
			fmt.Printf("  %5d      filtered (timeout)\n", port)
		}
		fmt.Println()
	}

	// 输出统计信息
	fmt.Println("=== 统计信息 ===")
	fmt.Printf("耗时: %v\n", elapsed.Round(time.Millisecond))
	fmt.Printf("总计: %d\n", stats.Total)
	fmt.Printf("开放: %d\n", stats.Open)
	fmt.Printf("关闭: %d\n", stats.Closed)
	fmt.Printf("超时: %d\n", stats.Filtered)
	fmt.Println()

	// 输出总结
	if stats.Open > 0 {
		fmt.Printf("发现 %d 个开放端口\n", stats.Open)
	} else {
		fmt.Println("未发现开放端口")
	}
}
