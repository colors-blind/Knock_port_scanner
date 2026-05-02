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

const (
	DefaultTimeout     = 2 * time.Second
	DefaultConcurrency = 50
	MaxConcurrency     = 1000
)

func main() {
	var (
		target      string
		portRange   string
		timeoutSec  int
		concurrency int
		verbose     bool
		showHelp    bool
	)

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

	flag.Parse()

	if showHelp {
		flag.Usage()
		os.Exit(0)
	}

	if target == "" || portRange == "" {
		fmt.Fprintln(os.Stderr, "错误: 必须指定目标主机和端口范围")
		fmt.Fprintln(os.Stderr)
		flag.Usage()
		os.Exit(1)
	}

	ports, err := ParsePortRange(portRange)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: 端口范围无效: %v\n", err)
		os.Exit(1)
	}

	if concurrency <= 0 {
		concurrency = DefaultConcurrency
	}
	if concurrency > MaxConcurrency {
		concurrency = MaxConcurrency
	}

	if timeoutSec <= 0 {
		timeoutSec = int(DefaultTimeout.Seconds())
	}
	timeout := time.Duration(timeoutSec) * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigChan
		fmt.Fprintln(os.Stderr, "\n收到中断信号，正在停止...")
		cancel()
	}()

	fmt.Printf("Knock-Go 2.0 [TCP端口扫描工具 - Go并发版]\n")
	fmt.Printf("目标: %s\n", target)
	fmt.Printf("端口数: %d (%s)\n", len(ports), formatPortSummary(ports))
	fmt.Printf("并发数: %d\n", concurrency)
	fmt.Printf("超时: %v\n", timeout)
	fmt.Println("按 Ctrl+C 停止")
	fmt.Println()

	config := &ScannerConfig{
		Target:      target,
		Ports:       ports,
		Timeout:     timeout,
		Concurrency: concurrency,
		Verbose:     verbose,
	}

	scanner := NewScanner(config)

	if verbose {
		fmt.Println("开始扫描 (实时输出):")
	} else {
		fmt.Println("开始扫描...")
	}
	fmt.Println()

	start := time.Now()
	results := scanner.Scan(ctx)
	elapsed := time.Since(start)

	fmt.Println()
	printResults(results, elapsed)

	if len(results) < len(ports) {
		os.Exit(130)
	}
}

func formatPortSummary(ports []int) string {
	if len(ports) == 0 {
		return "none"
	}

	sort.Ints(ports)
	var parts []string

	start := ports[0]
	prev := ports[0]

	for i := 1; i < len(ports); i++ {
		if ports[i] != prev+1 {
			if start == prev {
				parts = append(parts, fmt.Sprintf("%d", start))
			} else {
				parts = append(parts, fmt.Sprintf("%d-%d", start, prev))
			}
			start = ports[i]
		}
		prev = ports[i]
	}

	if start == prev {
		parts = append(parts, fmt.Sprintf("%d", start))
	} else {
		parts = append(parts, fmt.Sprintf("%d-%d", start, prev))
	}

	return strings.Join(parts, ",")
}

func printResults(results []ScanResult, elapsed time.Duration) {
	stats := CalculateStatistics(results)
	openPorts := GetOpenPorts(results)

	fmt.Println("=== 扫描结果 ===")
	fmt.Println()

	if len(openPorts) > 0 {
		fmt.Printf("开放端口 (%d):\n", stats.Open)
		fmt.Println("-----------------------------------")
		for _, port := range openPorts {
			fmt.Printf("  %5d/tcp  OPEN\n", port)
		}
		fmt.Println()
	}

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

	fmt.Println("=== 统计信息 ===")
	fmt.Printf("耗时: %v\n", elapsed.Round(time.Millisecond))
	fmt.Printf("总计: %d\n", stats.Total)
	fmt.Printf("开放: %d\n", stats.Open)
	fmt.Printf("关闭: %d\n", stats.Closed)
	fmt.Printf("超时: %d\n", stats.Filtered)
	fmt.Println()

	if stats.Open > 0 {
		fmt.Printf("发现 %d 个开放端口\n", stats.Open)
	} else {
		fmt.Println("未发现开放端口")
	}
}
