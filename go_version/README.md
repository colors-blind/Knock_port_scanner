# Knock-Go - 高性能 TCP 端口扫描工具

## 简介

Knock-Go 是使用 Go 语言重构的端口扫描工具，采用 Go 原生并发特性（goroutine + channel）实现高性能端口扫描。

与原 C 版本相比，Go 版本：
- ✅ **更稳定**：使用 TCP Connect 扫描，无需 raw socket，无需 root 权限
- ✅ **更现代**：采用 Go 原生并发模型，上下文优雅取消
- ✅ **更易用**：简洁的命令行参数，美观的输出格式
- ✅ **跨平台**：支持 Linux、macOS、Windows

## 技术实现

### 扫描方式

Knock-Go 使用 **TCP Connect 扫描**：
- 调用系统的 `connect()` 系统调用完成完整的 TCP 三次握手
- 连接成功 = 端口开放
- 连接被拒绝（RST）= 端口关闭
- 连接超时 = 端口可能被防火墙过滤

**优点**：
- 不需要 root 权限
- 跨平台兼容性好
- 实现简单稳定

**缺点**：
- 比 SYN 扫描稍慢（需要完整握手）
- 容易被目标系统记录到日志

### 并发模型

采用 **Worker Pool** 模式：
```
                    ┌──────────────┐
                    │  端口任务队列  │
                    │  (channel)   │
                    └──────┬───────┘
                           │
         ┌─────────────────┼─────────────────┐
         │                 │                 │
    ┌────▼────┐      ┌────▼────┐      ┌────▼────┐
    │ Worker  │      │ Worker  │      │ Worker  │
    │Goroutine│      │Goroutine│      │Goroutine│
    └────┬────┘      └────┬────┘      └────┬────┘
         │                 │                 │
         └─────────────────┼─────────────────┘
                           │
                    ┌──────▼───────┐
                    │  结果收集器   │
                    │  (channel)   │
                    └──────────────┘
```

- **任务分发**：主 goroutine 把端口发送到 `portChan`
- **工作单元**：固定数量的 worker goroutine 从 channel 读取端口并扫描
- **结果收集**：worker 把扫描结果发送到 `resultChan`
- **优雅取消**：使用 `context.Context` 支持 Ctrl+C 中断

## 编译要求

- Go 1.21 或更高版本
- 无外部依赖（只使用标准库）

## 编译

```bash
cd go_version
go build -o knock-go .
```

或者直接运行（不编译）：

```bash
go run . -t localhost -p 22,80,443
```

## 使用方法

### 基本语法

```bash
./knock-go [选项]
```

### 选项

| 选项 | 简写 | 默认值 | 说明 |
|------|------|--------|------|
| `-target` | `-t` | 必需 | 目标主机名或 IP 地址 |
| `-ports` | `-p` | 必需 | 端口范围 |
| `-timeout` | `-T` | 2 | 超时时间（秒） |
| `-concurrency` | `-N` | 50 | 并发数（最大 1000） |
| `-verbose` | `-v` | false | 实时输出每个端口状态 |
| `-help` | `-h` | - | 显示帮助信息 |

### 端口范围格式

支持以下格式：

| 格式 | 示例 | 说明 |
|------|------|------|
| 单个端口 | `22` | 只扫描 22 端口 |
| 端口范围 | `1-1000` | 扫描 1 到 1000 |
| 多个端口 | `22,80,443` | 扫描这三个端口 |
| 混合格式 | `21-25,80,8080-8090` | 组合使用 |

### 使用示例

#### 1. 扫描常用端口

```bash
./knock-go -t localhost -p 22,80,443,8080
```

#### 2. 扫描端口范围

```bash
./knock-go -t 192.168.1.1 -p 1-1000
```

#### 3. 高并发扫描

```bash
./knock-go -t example.com -p 1-65535 -N 200
```

#### 4. 实时输出进度

```bash
./knock-go -t localhost -p 1-100 -v
```

#### 5. 自定义超时

```bash
./knock-go -t 192.168.1.1 -p 1-1000 -T 3
```

## 输出示例

```
Knock-Go 2.0 [TCP端口扫描工具 - Go并发版]
目标: localhost
端口数: 5 (22,80,443,8080,9090)
并发数: 50
超时: 2s
按 Ctrl+C 停止

开始扫描...

=== 扫描结果 ===

开放端口 (2):
-----------------------------------
     22/tcp  OPEN
     80/tcp  OPEN

=== 统计信息 ===
耗时: 2.002s
总计: 5
开放: 2
关闭: 2
超时: 1

发现 2 个开放端口
```

## 完整帮助

```bash
./knock-go -h
```

## 与原 C 版本对比

| 特性 | C 版本 (原) | Go 版本 (新) |
|------|-------------|--------------|
| 扫描方式 | SYN/FIN/XMAS (raw socket) | TCP Connect |
| 并发模型 | pthread + mutex | goroutine + channel |
| Root 权限 | 必需 | 不需要 |
| 跨平台 | 仅限 Linux | Linux/macOS/Windows |
| 外部依赖 | libnet, libpcap | 无（纯标准库） |
| 稳定性 | 复杂，易出错 | 简单稳定 |

## 注意事项

1. **法律合规**：仅对您拥有或有授权的系统进行端口扫描
2. **网络影响**：高并发扫描可能对目标网络造成影响
3. **防火墙**：现代防火墙可能会检测和阻止端口扫描
4. **限流**：某些系统会对快速连接尝试进行限流

## 项目结构

```
go_version/
├── go.mod        # Go 模块定义
├── main.go       # 命令行入口和参数解析
├── scanner.go    # 核心扫描逻辑
├── portrange.go  # 端口范围解析
└── README.md     # 本文档
```

## 核心代码说明

### scanner.go - 扫描器

```go
type Scanner struct {
    config *ScannerConfig
}

// 创建扫描器
scanner := NewScanner(&ScannerConfig{
    Target:      "localhost",
    Ports:       []int{22, 80, 443},
    Timeout:     2 * time.Second,
    Concurrency: 50,
    Verbose:     false,
})

// 执行扫描（支持上下文取消）
results := scanner.Scan(ctx)
```

### Worker Pool 实现

```go
func (s *Scanner) Scan(ctx context.Context) []ScanResult {
    portChan := make(chan int, s.config.Concurrency)
    resultChan := make(chan ScanResult, s.config.Concurrency)

    // 启动 worker
    for i := 0; i < s.config.Concurrency; i++ {
        go func() {
            for port := range portChan {
                resultChan <- s.scanPort(ctx, port)
            }
        }()
    }

    // 发送任务
    for _, port := range s.config.Ports {
        select {
        case <-ctx.Done():
            return nil
        case portChan <- port:
        }
    }
    // ...
}
```

## 许可证

MIT License

## 参考

- [Go net.Dialer 文档](https://pkg.go.dev/net#Dialer)
- [Go Context 文档](https://pkg.go.dev/context)
- [端口扫描技术 - Wikipedia](https://en.wikipedia.org/wiki/Port_scanner)
