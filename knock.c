/*
 *  $Id: knock.c,v 1.1.1.1 2002/03/13 21:01:12 route Exp $
 *
 *  Building Open Source Network Security Tools
 *  knock.c - Port Scanning Technique example code
 *
 *  Copyright (c) 2002 Mike D. Schiffman <mike@infonexus.com>
 *  All rights reserved.
 *
 *  更新: 多线程优化版本
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 */

#include "./knock.h"

// 用于信号处理的全局停止标志
static volatile sig_atomic_t g_stop_flag = 0;

// 全局互斥锁：保护 libnet/pcap 的初始化
// 某些版本的 libnet/pcap 可能不是完全线程安全的
static pthread_mutex_t g_init_mutex = PTHREAD_MUTEX_INITIALIZER;

// 线程入口函数声明
static void *worker_thread(void *arg);

// 初始化单个工作线程的网络上下文
static int init_worker_context(struct thread_worker *worker);

// 清理工作线程的网络上下文
static void cleanup_worker_context(struct thread_worker *worker);

// 从任务队列获取下一个端口
static int get_next_port(struct scan_context *ctx, uint16_t *port);

// 单个端口扫描 (工作线程调用)
static int scan_single_port(struct thread_worker *worker, uint16_t port);

// 构造探测包
static int build_probe_packet(struct thread_worker *worker, uint16_t port);

// 发送数据包
static int send_probe_packet(struct thread_worker *worker);

// 捕获响应并判断端口状态
static int capture_and_analyze(struct thread_worker *worker, uint16_t dst_port,
        uint16_t src_port);

// 记录扫描结果
static void record_result(struct scan_context *ctx, uint16_t port, int status);

// 聚合并输出最终结果
static void aggregate_and_print_results(struct scan_context *ctx);

// 获取状态字符串
static const char *status_to_string(int status);

// 比较函数用于 qsort
static int compare_results(const void *a, const void *b);

// 全局变量指向当前扫描上下文 (用于信号处理)
static struct scan_context *g_current_ctx = NULL;

int main(int argc, char **argv) {
    int c;
    uint8_t flags, to;
    uint8_t scan_type, scan_subtype;
    char *device;
    struct knock_pack *kp;
    char errbuf[LIBNET_ERRBUF_SIZE], host[512], p_list[100];
    int num_threads = DEFAULT_THREADS;

    printf("Knock 2.0 [TCP / UDP port scanning tool - Multi-threaded]\n");

    to = 0;
    flags = 0;
    device = NULL;
    scan_type = SCAN_TCP;
    scan_subtype = SCAN_TCP_SYN;
    memset(host, 0, sizeof(host));

    // 解析命令行参数
    while ((c = getopt(argc, argv, "hi:T:t:uN:")) != EOF) {
        switch (c) {
        case 'h':
            usage(argv[0]);
            exit(EXIT_SUCCESS);
            break;
        case 'i':
            device = optarg;
            break;
        case 'T':
            to = (uint8_t)atoi(optarg);
            break;
        case 't':
            scan_type = SCAN_TCP;
            scan_subtype = (uint8_t)atoi(optarg);
            switch (scan_subtype) {
            case SCAN_TCP_SYN:
                break;
            case SCAN_TCP_FIN:
                break;
            case SCAN_TCP_XMAS:
                break;
            default:
                usage(argv[0]);
                exit(EXIT_FAILURE);
            }
            break;
        case 'u':
            scan_type = SCAN_UDP;
            break;
        case 'N':
            num_threads = atoi(optarg);
            if (num_threads < 1) num_threads = 1;
            if (num_threads > MAX_THREADS) num_threads = MAX_THREADS;
            break;
        default:
            usage(argv[0]);
            exit(EXIT_FAILURE);
        }
    }

    // 检查位置参数
    c = argc - optind;
    if (c != 2) {
        usage(argv[0]);
        exit(EXIT_FAILURE);
    } else {
        // 目标主机
        strncpy(host, argv[optind], sizeof(host) - 1);
        // 端口列表
        strncpy(p_list, argv[optind + 1], sizeof(p_list) - 1);
    }

    // 初始化knock
    kp = knock_init(device, flags, host, scan_type, scan_subtype, to,
            p_list, errbuf);
    if (kp == NULL) {
        fprintf(stderr, "knock_init() failed: %s\n", errbuf);
        return EXIT_FAILURE;
    }
    kp->num_threads = num_threads;

    // 输出扫描类型
    printf("Threads: %d\n", num_threads);
    switch (scan_type) {
    case SCAN_UDP:
        printf("UDP");
        break;
    case SCAN_TCP:
        switch (scan_subtype) {
        case SCAN_TCP_SYN:
            printf("TCP Half-open (SYN)");
            break;
        case SCAN_TCP_FIN:
            printf("TCP Stealth FIN");
            break;
        case SCAN_TCP_XMAS:
            printf("TCP Stealth XMAS");
            break;
        }
        break;
    }
    printf("-based port scan\n");
    printf("<ctrl-c> to quit\n\n");

    // 开始端口扫描 (多线程)
    knock(kp);

    // 输出汇总
    printf("\n--- Scan Summary ---\n");
    printf("%d %s open\n", kp->ports_open, kp->ports_open == 1 ?
            "port" : "ports");

    knock_destroy(kp);
    return EXIT_SUCCESS;
}

struct knock_pack *knock_init(char *device, uint8_t flags, char *host,
        uint8_t scan_type, uint8_t scan_subtype, uint8_t to, char *p_list,
        char *errbuf) {
    struct knock_pack *kp;
    pcap_if_t *alldevs;
    libnet_t *temp_l;
    libnet_plist_t *plist;
    uint16_t bport, eport;
    int total_ports = 0;
    int i;

    // 捕获中断信号
    if (catch_sig(SIGINT, cleanup) == -1) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE, "can't catch SIGINT signal.\n");
        return NULL;
    }

    // 分配主上下文结构
    kp = calloc(1, sizeof(struct knock_pack));
    if (kp == NULL) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE, "%s", strerror(errno));
        return NULL;
    }

    kp->flags = flags;
    kp->scan_type = scan_type;
    kp->scan_subtype = scan_subtype;
    kp->to = to == 0 ? NETWORK_TIMEOUT : to;

    // 如果未指定设备，使用pcap_findalldevs查找
    if (device == NULL) {
        if (pcap_findalldevs(&alldevs, errbuf) == -1) {
            free(kp);
            return NULL;
        }
        if (alldevs == NULL) {
            snprintf(errbuf, PCAP_ERRBUF_SIZE, "no network devices found\n");
            free(kp);
            return NULL;
        }
        device = alldevs->name;
    }
    // 保存设备名
    kp->device = strdup(device);
    if (alldevs) {
        pcap_freealldevs(alldevs);
    }

    // 临时初始化libnet以获取IP和解析端口
    temp_l = libnet_init(LIBNET_RAW4, kp->device, errbuf);
    if (temp_l == NULL) {
        free(kp->device);
        free(kp);
        return NULL;
    }

    // 获取本机IP
    kp->src_ip = libnet_get_ipaddr4(temp_l);

    // 解析目标主机
    if (!(kp->dst_ip = libnet_name2addr4(temp_l, host, LIBNET_RESOLVE))) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE, "libnet_name2addr4(): %s",
                libnet_geterror(temp_l));
        libnet_destroy(temp_l);
        free(kp->device);
        free(kp);
        return NULL;
    }

    // 解析端口列表，统计端口总数
    if (libnet_plist_chain_new(temp_l, &plist, p_list) == -1) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE, "libnet_plist_chain_new(): %s",
                libnet_geterror(temp_l));
        libnet_destroy(temp_l);
        free(kp->device);
        free(kp);
        return NULL;
    }

    // 第一遍: 统计端口总数
    while (libnet_plist_chain_next_pair(plist, &bport, &eport) > 0) {
        if (bport > 0 && eport >= bport) {
            total_ports += (eport - bport + 1);
        }
    }
    libnet_plist_chain_free(plist);

    // 分配扫描上下文
    kp->scan_ctx = calloc(1, sizeof(struct scan_context));
    if (kp->scan_ctx == NULL) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE, "malloc failed: %s", strerror(errno));
        libnet_destroy(temp_l);
        free(kp->device);
        free(kp);
        return NULL;
    }

    // 初始化互斥锁
    pthread_mutex_init(&kp->scan_ctx->queue_mutex, NULL);
    pthread_mutex_init(&kp->scan_ctx->result_mutex, NULL);

    // 分配端口队列
    kp->scan_ctx->port_queue = calloc(total_ports, sizeof(uint16_t));
    if (kp->scan_ctx->port_queue == NULL) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE, "malloc queue failed: %s", strerror(errno));
        pthread_mutex_destroy(&kp->scan_ctx->queue_mutex);
        pthread_mutex_destroy(&kp->scan_ctx->result_mutex);
        free(kp->scan_ctx);
        libnet_destroy(temp_l);
        free(kp->device);
        free(kp);
        return NULL;
    }
    kp->scan_ctx->queue_size = total_ports;
    kp->scan_ctx->queue_head = 0;
    kp->scan_ctx->queue_tail = 0;

    // 重新解析端口列表，填充队列
    if (libnet_plist_chain_new(temp_l, &plist, p_list) == -1) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE, "libnet_plist_chain_new(): %s",
                libnet_geterror(temp_l));
        free(kp->scan_ctx->port_queue);
        pthread_mutex_destroy(&kp->scan_ctx->queue_mutex);
        pthread_mutex_destroy(&kp->scan_ctx->result_mutex);
        free(kp->scan_ctx);
        libnet_destroy(temp_l);
        free(kp->device);
        free(kp);
        return NULL;
    }

    // 第二遍: 填充端口队列
    while (libnet_plist_chain_next_pair(plist, &bport, &eport) > 0) {
        for (i = bport; i <= eport && i > 0; i++) {
            if (kp->scan_ctx->queue_tail < total_ports) {
                kp->scan_ctx->port_queue[kp->scan_ctx->queue_tail++] = (uint16_t)i;
            }
        }
    }
    libnet_plist_chain_free(plist);
    libnet_destroy(temp_l);

    // 初始化结果数组
    for (i = 0; i < MAX_PORTS; i++) {
        kp->scan_ctx->results[i].port = (uint16_t)i;
        kp->scan_ctx->results[i].status = PORT_UNSCANNED;
    }

    // 设置全局上下文指针用于信号处理
    g_current_ctx = kp->scan_ctx;

    return kp;
}

void knock_destroy(struct knock_pack *kp) {
    if (kp == NULL) {
        return;
    }

    if (kp->scan_ctx) {
        if (kp->scan_ctx->port_queue) {
            free(kp->scan_ctx->port_queue);
        }
        if (kp->scan_ctx->workers) {
            free(kp->scan_ctx->workers);
        }
        pthread_mutex_destroy(&kp->scan_ctx->queue_mutex);
        pthread_mutex_destroy(&kp->scan_ctx->result_mutex);
        free(kp->scan_ctx);
    }

    if (kp->device) {
        free(kp->device);
    }

    // 兼容旧字段
    if (kp->p) {
        pcap_close(kp->p);
    }
    if (kp->l) {
        libnet_destroy(kp->l);
    }

    free(kp);
    g_current_ctx = NULL;
}

int catch_sig(int signo, void (*handler)()) {
    struct sigaction action;

    action.sa_handler = handler;
    sigemptyset(&action.sa_mask);
    action.sa_flags = 0;

    if (sigaction(signo, &action, NULL) == -1) {
        return -1;
    } else {
        return 1;
    }
}

void knock(struct knock_pack *kp) {
    int i;
    struct scan_context *ctx = kp->scan_ctx;

    ctx->num_threads = kp->num_threads;
    ctx->stop = 0;
    g_stop_flag = 0;

    // 分配工作线程结构
    ctx->workers = calloc(ctx->num_threads, sizeof(struct thread_worker));
    if (ctx->workers == NULL) {
        fprintf(stderr, "Failed to allocate worker structures\n");
        return;
    }

    printf("Starting %d threads...\n\n", ctx->num_threads);

    // 预先转换 IP 地址为字符串 (使用线程安全的 inet_ntop)
    // 注意: 使用 struct in_addr 类型以确保类型正确
    struct in_addr src_in, dst_in;
    char src_ip_str[INET_ADDRSTRLEN];
    char dst_ip_str[INET_ADDRSTRLEN];

    src_in.s_addr = kp->src_ip;
    dst_in.s_addr = kp->dst_ip;

    if (inet_ntop(AF_INET, &src_in, src_ip_str, sizeof(src_ip_str)) == NULL) {
        snprintf(src_ip_str, sizeof(src_ip_str), "127.0.0.1");
    }
    if (inet_ntop(AF_INET, &dst_in, dst_ip_str, sizeof(dst_ip_str)) == NULL) {
        snprintf(dst_ip_str, sizeof(dst_ip_str), "127.0.0.1");
    }

    printf("Source IP: %s, Target IP: %s\n", src_ip_str, dst_ip_str);
    printf("Device: %s\n", kp->device ? kp->device : "(auto)");

    // 创建工作线程
    for (i = 0; i < ctx->num_threads; i++) {
        ctx->workers[i].thread_id = i;
        ctx->workers[i].ctx = ctx;                    // 设置上下文指针
        ctx->workers[i].device = kp->device;
        ctx->workers[i].src_ip = kp->src_ip;
        ctx->workers[i].dst_ip = kp->dst_ip;
        // 使用 snprintf 安全复制字符串
        snprintf(ctx->workers[i].src_ip_str, sizeof(ctx->workers[i].src_ip_str),
                 "%s", src_ip_str);
        snprintf(ctx->workers[i].dst_ip_str, sizeof(ctx->workers[i].dst_ip_str),
                 "%s", dst_ip_str);
        ctx->workers[i].src_port_base = (uint16_t)(SOURCE_PORT_BASE + i * 100);
        ctx->workers[i].scan_type = kp->scan_type;
        ctx->workers[i].scan_subtype = kp->scan_subtype;
        ctx->workers[i].timeout = kp->to;

        if (pthread_create(&ctx->workers[i].tid, NULL, worker_thread,
                &ctx->workers[i]) != 0) {
            perror("pthread_create");
            ctx->num_threads = i;
            break;
        }
    }

    // 等待所有线程完成
    for (i = 0; i < ctx->num_threads; i++) {
        pthread_join(ctx->workers[i].tid, NULL);
    }

    // 聚合并输出结果
    aggregate_and_print_results(ctx);

    // 统计开放端口
    kp->ports_open = 0;
    for (i = 0; i < MAX_PORTS; i++) {
        if (ctx->results[i].status == PORT_OPEN ||
            ctx->results[i].status == PORT_OPEN_TIMEDOUT) {
            kp->ports_open++;
        }
    }

    free(ctx->workers);
    ctx->workers = NULL;
}

// 工作线程主函数
static void *worker_thread(void *arg) {
    struct thread_worker *worker = (struct thread_worker *)arg;
    struct scan_context *ctx = worker->ctx;  // 使用传入的上下文指针，不依赖全局变量
    uint16_t port;
    int status;

    // 安全检查：确保上下文有效
    if (ctx == NULL) {
        fprintf(stderr, "Thread %d: NULL context\n", worker->thread_id);
        return NULL;
    }

    // 初始化本线程的网络上下文
    if (init_worker_context(worker) != 0) {
        fprintf(stderr, "Thread %d: failed to initialize context\n",
                worker->thread_id);
        return NULL;
    }

    // 从任务队列获取端口并扫描
    while (!ctx->stop && !g_stop_flag && get_next_port(ctx, &port) == 0) {
        status = scan_single_port(worker, port);
        record_result(ctx, port, status);

        // 实时输出
        pthread_mutex_lock(&ctx->result_mutex);
        printf("port %d: %s\n", port, status_to_string(status));
        pthread_mutex_unlock(&ctx->result_mutex);
    }

    // 清理
    cleanup_worker_context(worker);
    return NULL;
}

// 初始化单个工作线程的网络上下文
static int init_worker_context(struct thread_worker *worker) {
    // 安全检查
    if (worker->device == NULL) {
        fprintf(stderr, "Thread %d: device is NULL\n", worker->thread_id);
        return -1;
    }

    printf("Thread %d: initializing on device %s...\n",
           worker->thread_id, worker->device);

    // 使用互斥锁保护 libnet/pcap 初始化
    // 某些版本的 libnet/pcap 可能不是线程安全的
    pthread_mutex_lock(&g_init_mutex);

    // 初始化libnet
    worker->l = libnet_init(LIBNET_RAW4, worker->device, worker->errbuf);
    if (worker->l == NULL) {
        fprintf(stderr, "Thread %d: libnet_init failed: %s\n",
                worker->thread_id, worker->errbuf);
        pthread_mutex_unlock(&g_init_mutex);
        return -1;
    }

    // 初始化pcap
    worker->p = pcap_create(worker->device, worker->errbuf);
    if (worker->p == NULL) {
        fprintf(stderr, "Thread %d: pcap_create failed: %s\n",
                worker->thread_id, worker->errbuf);
        libnet_destroy(worker->l);
        worker->l = NULL;
        pthread_mutex_unlock(&g_init_mutex);
        return -1;
    }

    pthread_mutex_unlock(&g_init_mutex);

    // pcap 的选项设置和激活不需要互斥锁（每个线程有独立句柄）
    if (pcap_set_snaplen(worker->p, SNAPLEN) != 0 ||
        pcap_set_promisc(worker->p, PROMISC) != 0 ||
        pcap_set_timeout(worker->p, TIMEOUT) != 0 ||
        pcap_activate(worker->p) != 0) {
        fprintf(stderr, "Thread %d: pcap setup failed: %s\n",
                worker->thread_id, pcap_geterr(worker->p));
        pcap_close(worker->p);
        worker->p = NULL;
        libnet_destroy(worker->l);
        worker->l = NULL;
        return -1;
    }

    // 检查数据链路层类型
    // 注意: loopback 接口在某些系统上可能返回 DLT_NULL 或其他类型
    int dlt = pcap_datalink(worker->p);
    if (dlt != DLT_EN10MB) {
        // 如果不是以太网，可能是 loopback 接口
        // 打印警告但继续（某些系统上 loopback 也是 DLT_EN10MB）
        printf("Thread %d: warning - datalink type is %d (expected %d for Ethernet)\n",
               worker->thread_id, dlt, DLT_EN10MB);
    }

    worker->ip_tag = 0;
    worker->tcpudp_tag = 0;

    printf("Thread %d: initialized successfully\n", worker->thread_id);
    return 0;
}

// 清理工作线程上下文
static void cleanup_worker_context(struct thread_worker *worker) {
    if (worker->p) {
        pcap_close(worker->p);
        worker->p = NULL;
    }
    if (worker->l) {
        libnet_destroy(worker->l);
        worker->l = NULL;
    }
}

// 从任务队列获取下一个端口
static int get_next_port(struct scan_context *ctx, uint16_t *port) {
    pthread_mutex_lock(&ctx->queue_mutex);
    if (ctx->queue_head >= ctx->queue_tail) {
        pthread_mutex_unlock(&ctx->queue_mutex);
        return -1;
    }
    *port = ctx->port_queue[ctx->queue_head++];
    pthread_mutex_unlock(&ctx->queue_mutex);
    return 0;
}

// 扫描单个端口
static int scan_single_port(struct thread_worker *worker, uint16_t port) {
    uint16_t src_port;

    // 使用线程特定的源端口，避免冲突
    src_port = (uint16_t)(worker->src_port_base + (port % 100));

    // 构造探测包
    if (build_probe_packet(worker, port) == -1) {
        return PORT_CLOSED_TIMEDOUT;
    }

    // 发送
    if (send_probe_packet(worker) == -1) {
        return PORT_CLOSED_TIMEDOUT;
    }

    // 捕获并分析响应
    return capture_and_analyze(worker, port, src_port);
}

// 构造探测包
static int build_probe_packet(struct thread_worker *worker, uint16_t dst_port) {
    uint8_t control = 0;
    uint16_t protocol;
    uint32_t packet_size;
    uint16_t src_port;

    src_port = (uint16_t)(worker->src_port_base + (dst_port % 100));
    packet_size = LIBNET_IPV4_H + (worker->scan_type == SCAN_TCP ?
            LIBNET_TCP_H : LIBNET_UDP_H);
    protocol = worker->scan_type == SCAN_TCP ? IPPROTO_TCP : IPPROTO_UDP;

    if (worker->scan_type == SCAN_TCP) {
        switch (worker->scan_subtype) {
        case SCAN_TCP_SYN:
            control = TH_SYN;
            break;
        case SCAN_TCP_FIN:
            control = TH_FIN;
            break;
        case SCAN_TCP_XMAS:
            control = TH_FIN | TH_URG | TH_PUSH;
            break;
        }

        worker->tcpudp_tag = libnet_build_tcp(
            src_port,                       // 源端口
            dst_port,                       // 目标端口
            0x00000bad,                     // 序列号
            0x0000bad0,                     // 确认号
            control,                        // 控制标志
            32767,                          // 窗口大小
            0,                              // 校验和(自动)
            0,                              // 紧急指针
            LIBNET_TCP_H,                   // TCP头大小
            NULL,                           // 负载
            0,                              // 负载大小
            worker->l,                      // libnet上下文
            worker->tcpudp_tag);            // ptag
        if (worker->tcpudp_tag == -1) {
            snprintf(worker->errbuf, sizeof(worker->errbuf),
                    "TCP build: %s\n", libnet_geterror(worker->l));
            return -1;
        }
    } else {
        // UDP
        worker->tcpudp_tag = libnet_build_udp(
            src_port,                       // 源端口
            dst_port,                       // 目标端口
            LIBNET_UDP_H,                   // 包大小
            0,                              // 校验和(自动)
            NULL,                           // 负载
            0,                              // 负载大小
            worker->l,                      // libnet句柄
            worker->tcpudp_tag);            // ptag
        if (worker->tcpudp_tag == -1) {
            snprintf(worker->errbuf, sizeof(worker->errbuf),
                    "UDP build: %s\n", libnet_geterror(worker->l));
            return -1;
        }
    }

    // 构造IP头
    worker->ip_tag = libnet_build_ipv4(
        packet_size,                            // 总包大小
        0,                                      // TOS
        242,                                    // 标识
        0,                                      // 分片
        64,                                     // TTL
        protocol,                               // 协议
        0,                                      // 校验和(自动)
        worker->src_ip,                         // 源IP
        worker->dst_ip,                         // 目标IP
        NULL,                                   // 负载
        0,                                      // 负载大小
        worker->l,                              // libnet句柄
        worker->ip_tag);                        // ptag
    if (worker->ip_tag == -1) {
        snprintf(worker->errbuf, sizeof(worker->errbuf),
                "IP build: %s\n", libnet_geterror(worker->l));
        return -1;
    }

    return 0;
}

// 发送探测包
static int send_probe_packet(struct thread_worker *worker) {
    int ret = libnet_write(worker->l);
    if (ret == -1) {
        snprintf(worker->errbuf, sizeof(worker->errbuf),
                "libnet_write: %s\n", libnet_geterror(worker->l));
    }
    return ret;
}

// 捕获响应并分析
static int capture_and_analyze(struct thread_worker *worker, uint16_t dst_port,
        uint16_t src_port) {
    uint16_t ip_hl;
    uint32_t pkt_len;
    time_t start;
    struct libnet_ipv4_hdr *ip;
    struct libnet_tcp_hdr *tcp;
    struct libnet_icmpv4_hdr *icmp;
    struct libnet_udp_hdr *udp;
    struct pcap_pkthdr *pkthdr;
    const uint8_t *pkt_data;
    int ret;
    char filter_str[256];
    struct bpf_program bpf_filter;
    bpf_u_int32 net, netmask;
    struct scan_context *ctx = worker->ctx;

    // 安全检查
    if (ctx == NULL) {
        return PORT_CLOSED_TIMEDOUT;
    }

    // 编译并设置BPF过滤器，只捕获与本次扫描相关的包
    // 使用预转换的IP字符串，避免 libnet_addr2name4() 的问题
    if (worker->scan_type == SCAN_TCP) {
        // 过滤: 来自目标IP，且TCP源端口=我们扫描的端口，或ICMP错误
        snprintf(filter_str, sizeof(filter_str),
                "(tcp and src host %s and tcp src port %d and tcp dst port %d) "
                "or (icmp and dst host %s)",
                worker->dst_ip_str,
                dst_port, src_port,
                worker->src_ip_str);
    } else {
        // UDP扫描: 主要看ICMP端口不可达
        snprintf(filter_str, sizeof(filter_str),
                "(icmp and dst host %s)",
                worker->src_ip_str);
    }

    // 获取网络掩码用于编译过滤器
    // 注意: pcap_lookupnet 需要两个非空指针 (net 和 netmask)
    if (pcap_lookupnet(worker->device, &net, &netmask, worker->errbuf) == -1) {
        // 如果失败，使用默认值 0 (表示网络掩码未知)
        netmask = 0;
    }

    // 编译并设置过滤器
    if (pcap_compile(worker->p, &bpf_filter, filter_str, 1, netmask) == -1) {
        // 过滤器编译失败，继续使用不过滤的方式
        // 这可能导致捕获到其他线程的响应，但至少不会崩溃
    } else {
        if (pcap_setfilter(worker->p, &bpf_filter) == -1) {
            // 设置失败，忽略
        }
        pcap_freecode(&bpf_filter);
    }

    // 循环捕获
    for (start = time(NULL); (time(NULL) - start) < worker->timeout;) {
        if (g_stop_flag || ctx->stop) {
            break;
        }

        ret = pcap_next_ex(worker->p, &pkthdr, &pkt_data);
        if (ret == -1 || ret == 0 || ret == -2) {
            continue;
        }

        // ============================================
        // 重要: 添加数据包长度检查，避免越界访问
        // ============================================
        pkt_len = pkthdr->caplen;

        // 至少需要以太网头 (14字节) + IP头 (最小20字节)
        if (pkt_len < (uint32_t)(14 + 20)) {
            continue;
        }

        // 跳过以太网头 (14字节)
        ip = (struct libnet_ipv4_hdr *)(pkt_data + 14);

        // 验证 IP 头长度字段 (ip_hl 是 4 位，表示 32-bit 字的数量)
        // 最小值为 5 (5*4=20 字节)，最大值为 15 (15*4=60 字节)
        if (ip->ip_hl < 5 || ip->ip_hl > 15) {
            continue;
        }
        ip_hl = (uint16_t)(ip->ip_hl << 2);

        // 检查是否有足够的数据包含 IP 头
        if (pkt_len < (uint32_t)(14 + ip_hl)) {
            continue;
        }

        // 根据协议类型处理
        switch (ip->ip_p) {
        case IPPROTO_TCP:
            if (worker->scan_type != SCAN_TCP) {
                continue;
            }

            // 检查是否有足够的数据包含 TCP 头 (最小 20 字节)
            if (pkt_len < (uint32_t)(14 + ip_hl + 20)) {
                continue;
            }

            tcp = (struct libnet_tcp_hdr *)(pkt_data + 14 + ip_hl);

            // 检查是否是对我们的响应
            if (ip->ip_src.s_addr == worker->dst_ip &&
                ip->ip_dst.s_addr == worker->src_ip &&
                ntohs(tcp->th_sport) == dst_port &&
                ntohs(tcp->th_dport) == src_port) {

                if ((tcp->th_flags & TH_SYN) && (tcp->th_flags & TH_ACK)) {
                    return PORT_OPEN;
                }
                if (tcp->th_flags & TH_RST) {
                    return PORT_CLOSED;
                }
            }
            continue;

        case IPPROTO_ICMP:
            // 检查是否有足够的数据包含 ICMP 不可达头
            // ICMP不可达 = 8字节头 + 原始IP头(至少20字节) + 原始UDP头(8字节)
            if (pkt_len < (uint32_t)(14 + ip_hl + 8 + 20 + 8)) {
                continue;
            }

            icmp = (struct libnet_icmpv4_hdr *)(pkt_data + 14 + ip_hl);

            // 只关心端口不可达
            if (icmp->icmp_type != ICMP_UNREACH ||
                icmp->icmp_code != ICMP_UNREACH_PORT) {
                continue;
            }

            // ICMP不可达中包含原始IP头和UDP头
            // 跳过: 以太网 + 外层IP + ICMP不可达头 (8字节)
            uint16_t inner_offset = (uint16_t)(14 + ip_hl + LIBNET_ICMPV4_UNREACH_H);

            // 检查内层 IP 头
            ip = (struct libnet_ipv4_hdr *)(pkt_data + inner_offset);

            // 验证内层 IP 头长度
            if (ip->ip_hl < 5 || ip->ip_hl > 15) {
                continue;
            }
            uint16_t inner_ip_hl = (uint16_t)(ip->ip_hl << 2);

            // 检查是否有足够数据包含内层 UDP 头
            if (pkt_len < (uint32_t)(inner_offset + inner_ip_hl + 8)) {
                continue;
            }

            // 内层 UDP 头
            udp = (struct libnet_udp_hdr *)(pkt_data + inner_offset + inner_ip_hl);

            // 验证这确实是我们发出的包
            if (ip->ip_src.s_addr == worker->src_ip &&
                ip->ip_dst.s_addr == worker->dst_ip &&
                ntohs(udp->uh_dport) == dst_port &&
                ntohs(udp->uh_sport) == src_port) {
                return PORT_CLOSED;
            }
            continue;

        default:
            continue;
        }
    }

    // 超时，根据扫描类型判断
    if (worker->scan_type == SCAN_TCP) {
        switch (worker->scan_subtype) {
        case SCAN_TCP_SYN:
            return PORT_CLOSED_TIMEDOUT;
        case SCAN_TCP_FIN:
        case SCAN_TCP_XMAS:
            return PORT_OPEN_TIMEDOUT;
        }
    } else {
        return PORT_OPEN_TIMEDOUT;
    }

    return PORT_CLOSED_TIMEDOUT;
}

// 记录结果
static void record_result(struct scan_context *ctx, uint16_t port, int status) {
    pthread_mutex_lock(&ctx->result_mutex);
    ctx->results[port].status = (uint8_t)status;
    strncpy(ctx->results[port].status_str, status_to_string(status),
            sizeof(ctx->results[port].status_str) - 1);
    ctx->result_count++;
    pthread_mutex_unlock(&ctx->result_mutex);
}

// 状态转字符串
static const char *status_to_string(int status) {
    switch (status) {
    case PORT_OPEN:
        return "open";
    case PORT_CLOSED:
        return "closed";
    case PORT_OPEN_TIMEDOUT:
        return "open? (timeout)";
    case PORT_CLOSED_TIMEDOUT:
        return "closed? (timeout)";
    default:
        return "unknown";
    }
}

// 比较函数
static int compare_results(const void *a, const void *b) {
    const struct port_result *ra = (const struct port_result *)a;
    const struct port_result *rb = (const struct port_result *)b;
    return (int)(ra->port - rb->port);
}

// 聚合并输出结果
static void aggregate_and_print_results(struct scan_context *ctx) {
    int i;
    int open_count = 0;
    int closed_count = 0;
    int timeout_count = 0;
    struct port_result *sorted;
    int sorted_count = 0;

    printf("\n=== Aggregated Scan Results ===\n\n");

    // 分配临时数组用于排序输出
    sorted = calloc(MAX_PORTS, sizeof(struct port_result));
    if (sorted == NULL) {
        printf("Memory allocation failed for result sorting\n");
        return;
    }

    // 统计并收集已扫描的端口
    for (i = 0; i < MAX_PORTS; i++) {
        if (ctx->results[i].status != PORT_UNSCANNED) {
            sorted[sorted_count] = ctx->results[i];
            sorted_count++;

            switch (ctx->results[i].status) {
            case PORT_OPEN:
                open_count++;
                break;
            case PORT_CLOSED:
                closed_count++;
                break;
            case PORT_OPEN_TIMEDOUT:
            case PORT_CLOSED_TIMEDOUT:
                timeout_count++;
                break;
            }
        }
    }

    // 按端口号排序
    qsort(sorted, sorted_count, sizeof(struct port_result), compare_results);

    // 输出开放的端口 (高亮显示)
    if (open_count > 0) {
        printf("Open Ports (%d):\n", open_count);
        printf("------------------------------------------------\n");
        for (i = 0; i < sorted_count; i++) {
            if (sorted[i].status == PORT_OPEN) {
                printf("  %5d/tcp  OPEN\n", sorted[i].port);
            }
        }
        printf("\n");
    }

    // 输出可能开放的端口
    int maybe_open = 0;
    for (i = 0; i < sorted_count; i++) {
        if (sorted[i].status == PORT_OPEN_TIMEDOUT) {
            maybe_open++;
        }
    }
    if (maybe_open > 0) {
        printf("Possibly Open Ports (timeout) (%d):\n", maybe_open);
        printf("------------------------------------------------\n");
        for (i = 0; i < sorted_count; i++) {
            if (sorted[i].status == PORT_OPEN_TIMEDOUT) {
                printf("  %5d      open? (timeout)\n", sorted[i].port);
            }
        }
        printf("\n");
    }

    // 输出汇总统计
    printf("=== Statistics ===\n");
    printf("Total ports scanned: %d\n", sorted_count);
    printf("  Open:              %d\n", open_count);
    printf("  Closed:            %d\n", closed_count);
    printf("  Timed out:         %d\n", timeout_count);

    free(sorted);
}

void cleanup(int signo) {
    (void)signo;  // 标记为未使用，消除警告
    g_stop_flag = 1;
    if (g_current_ctx) {
        g_current_ctx->stop = 1;
    }
    printf("\nInterrupt signal caught... stopping scan\n");
}

void usage(char *name) {
    printf("usage: %s [options] target_host port_list\n"
           "  Options:\n"
           "    -h\t\t\tshow this help message\n"
           "    -i device\t\tspecify network interface (e.g., eth0)\n"
           "    -T timeout\t\tseconds to wait for response (default: 2)\n"
           "    -t scantype\t\tTCP scan type:\n"
           "    \t\t\t  1 = TCP SYN half-open (default)\n"
           "    \t\t\t  2 = TCP Stealth FIN\n"
           "    \t\t\t  3 = TCP Stealth XMAS\n"
           "    -u\t\t\tUDP port scan\n"
           "    -N threads\t\tnumber of threads (default: %d, max: %d)\n"
           "\n"
           "  Port List Format:\n"
           "    Single port:    22\n"
           "    Port range:     1-1000\n"
           "    Multiple ports: 22,80,443\n"
           "    Mixed:          21-25,80,443,8080-8090\n"
           "\n",
           name, DEFAULT_THREADS, MAX_THREADS);
}

// 以下是为了保持API兼容的空函数/存根函数
// (实际多线程版本不使用这些)

int build_packet(struct knock_pack *kp) {
    // 存根: 多线程版本在线程内部构造包
    (void)kp;
    return 0;
}

int write_packet(struct knock_pack *kp) {
    // 存根
    (void)kp;
    return 0;
}

int receive_packet(struct knock_pack *kp) {
    // 存根
    (void)kp;
    return PORT_CLOSED;
}

/* EOF */
