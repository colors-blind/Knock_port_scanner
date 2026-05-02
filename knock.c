/*
 *  $Id: knock.c,v 1.1.1.1 2002/03/13 21:01:12 route Exp $
 *
 *  Building Open Source Network Security Tools
 *  knock.c - Port Scanning Technique example code
 *
 *  Copyright (c) 2002 Mike D. Schiffman <mike@infonexus.com>
 *  All rights reserved.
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

static volatile sig_atomic_t loop = 1;

int main(int argc, char **argv) {
    int c;
    uint8_t flags, to;
    uint8_t scan_type, scan_subtype;
    char *device;
    struct knock_pack *kp;
    char errbuf[LIBNET_ERRBUF_SIZE], host[512], p_list[100];

    printf("Knock 1.0 [TCP / UDP port scanning tool]\n");

    to = 0;
    flags = 0;
    device = NULL;
    scan_type = SCAN_TCP;
    scan_subtype = SCAN_TCP_SYN;
    memset(host, 0, sizeof(host));

    // 解析命令行参数
    while ((c = getopt(argc, argv, "hi:T:t:u")) != EOF) {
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

    // 初始化knock，这里会启动libpcap和libnet
    kp = knock_init(device, flags, host, scan_type, scan_subtype, to,
            p_list, errbuf);
    if (kp == NULL) {
        fprintf(stderr, "knock_init() failed: %s\n", errbuf);
        goto done;
    }

    // 输出扫描类型
    switch (scan_type) {
    case SCAN_UDP:
        printf("UDP");
        break;
    case SCAN_TCP:
        switch (scan_subtype) {
        case SCAN_TCP_SYN:
            printf("TCP Half-open");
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
    printf("<ctrl-c> to quit\n");

    // 开始端口扫描
    knock(kp);

done:
    if (kp) {
        printf("%d %s open\n", kp->ports_open, kp->ports_open == 1 ?
                "port" : "ports");
    }
    knock_destroy(kp);
    return EXIT_SUCCESS;
}

struct knock_pack *knock_init(char *device, uint8_t flags, char *host,
        uint8_t scan_type, uint8_t scan_subtype, uint8_t to, char *p_list,
        char *errbuf) {
    struct knock_pack *kp;
    pcap_if_t *alldevs;

    // 捕获中断信号，以便优雅退出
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

    // 如果未指定设备，使用pcap_findalldevs查找可用设备
    // 注意: pcap_lookupdev已被弃用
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
        // 使用第一个找到的设备
        device = alldevs->name;
    }

    // 使用新版pcap API: pcap_create + pcap_activate 替代 pcap_open_live
    kp->p = pcap_create(device, errbuf);
    if (kp->p == NULL) {
        if (alldevs) pcap_freealldevs(alldevs);
        free(kp);
        return NULL;
    }

    // 设置快照长度(捕获的最大字节数)
    if (pcap_set_snaplen(kp->p, SNAPLEN) != 0) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE, "pcap_set_snaplen: %s\n",
                pcap_geterr(kp->p));
        pcap_close(kp->p);
        if (alldevs) pcap_freealldevs(alldevs);
        free(kp);
        return NULL;
    }

    // 设置混杂模式
    if (pcap_set_promisc(kp->p, PROMISC) != 0) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE, "pcap_set_promisc: %s\n",
                pcap_geterr(kp->p));
        pcap_close(kp->p);
        if (alldevs) pcap_freealldevs(alldevs);
        free(kp);
        return NULL;
    }

    // 设置读超时
    if (pcap_set_timeout(kp->p, TIMEOUT) != 0) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE, "pcap_set_timeout: %s\n",
                pcap_geterr(kp->p));
        pcap_close(kp->p);
        if (alldevs) pcap_freealldevs(alldevs);
        free(kp);
        return NULL;
    }

    // 激活捕获句柄
    if (pcap_activate(kp->p) != 0) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE, "pcap_activate: %s\n",
                pcap_geterr(kp->p));
        pcap_close(kp->p);
        if (alldevs) pcap_freealldevs(alldevs);
        free(kp);
        return NULL;
    }

    // 确保是以太网数据链路层
    if (pcap_datalink(kp->p) != DLT_EN10MB) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE, "Knock only works with ethernet.\n");
        pcap_close(kp->p);
        if (alldevs) pcap_freealldevs(alldevs);
        free(kp);
        return NULL;
    }

    // 初始化libnet - 使用原始IPv4套接字
    kp->l = libnet_init(LIBNET_RAW4, device, errbuf);
    if (kp->l == NULL) {
        pcap_close(kp->p);
        if (alldevs) pcap_freealldevs(alldevs);
        free(kp);
        return NULL;
    }

    // 设备列表已不需要，释放之
    if (alldevs) {
        pcap_freealldevs(alldevs);
        alldevs = NULL;
    }

    // 获取本机IP地址
    kp->src_ip = libnet_get_ipaddr4(kp->l);

    // 解析目标主机名/IP
    if (!(kp->dst_ip = libnet_name2addr4(kp->l, host, LIBNET_RESOLVE))) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE, "libnet_name2addr4(): %s",
                libnet_geterror(kp->l));
        libnet_destroy(kp->l);
        pcap_close(kp->p);
        free(kp);
        return NULL;
    }

    // 初始化端口列表链
    if (libnet_plist_chain_new(kp->l, &kp->plist, p_list) == -1) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE, "libnet_plist_chain_new(): %s",
                libnet_geterror(kp->l));
        libnet_destroy(kp->l);
        pcap_close(kp->p);
        free(kp);
        return NULL;
    }

    return kp;
}

void knock_destroy(struct knock_pack *kp) {
    if (kp) {
        // 释放端口列表链
        if (kp->plist) {
            libnet_plist_chain_free(kp->plist);
        }
        // 关闭pcap捕获句柄
        if (kp->p) {
            pcap_close(kp->p);
        }
        // 销毁libnet上下文
        if (kp->l) {
            libnet_destroy(kp->l);
        }
        free(kp);
    }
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
    uint16_t bport, eport;

    // 循环扫描直到用户按Ctrl-C或所有端口扫描完毕
    for (; loop;) {
        // 获取下一个端口范围
        if (libnet_plist_chain_next_pair(kp->plist, &bport, &eport) < 1) {
            // 扫描完成
            loop = 0;
            continue;
        }

        // 扫描当前端口范围
        while (!(bport > eport) && bport != 0 && loop) {
            kp->port = bport++;

            // 构造端口扫描数据包
            if (build_packet(kp) == -1) {
                fprintf(stderr, "build_packet: %s", kp->errbuf);
                continue;
            }

            // 将数据包发送到网络
            if (write_packet(kp) == -1) {
                fprintf(stderr, "write_packet: %s", kp->errbuf);
                continue;
            }
            fprintf(stderr, "port %d: ", kp->port);

            // 监听响应并向用户报告端口状态
            switch (receive_packet(kp)) {
            case PORT_OPEN:
                printf("open\n");
                kp->ports_open++;
                break;
            case PORT_OPEN_TIMEDOUT:
                printf("open? (timeout)\n");
                kp->ports_open++;
                break;
            case PORT_CLOSED:
                printf("closed\n");
                break;
            case PORT_CLOSED_TIMEDOUT:
                printf("closed? (timeout)\n");
                break;
            }
        }
    }
}

int build_packet(struct knock_pack *kp) {
    uint8_t control = 0;
    uint16_t protocol;
    uint32_t packet_size;

    // 计算数据包总大小并确定扫描类型
    packet_size = LIBNET_IPV4_H + (kp->scan_type == SCAN_TCP ?
            LIBNET_TCP_H : LIBNET_UDP_H);
    protocol = kp->scan_type == SCAN_TCP ? IPPROTO_TCP : IPPROTO_UDP;

    switch (kp->scan_type) {
    case SCAN_TCP:
        // 设置TCP扫描标志位
        switch (kp->scan_subtype) {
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

        // 构造TCP头部
        // 注意: libnet使用ptag来复用已构建的数据包模板
        kp->tcpudp = libnet_build_tcp(
            SOURCE_PORT,                    // 源端口
            kp->port,                       // 目标端口
            0x00000bad,                     // 序列号
            0x0000bad0,                     // 确认号
            control,                        // 控制标志
            32767,                          // 窗口大小
            0,                              // 校验和(0表示自动计算)
            0,                              // 紧急指针
            LIBNET_TCP_H,                   // TCP包大小
            NULL,                           // 负载
            0,                              // 负载大小
            kp->l,                          // libnet上下文
            kp->tcpudp);                    // ptag(用于复用)
        if (kp->tcpudp == -1) {
            snprintf(kp->errbuf, sizeof(kp->errbuf),
                    "Can't build TCP header: %s\n", libnet_geterror(kp->l));
            return -1;
        }
        break;

    case SCAN_UDP:
        // 构造UDP头部
        kp->tcpudp = libnet_build_udp(
            SOURCE_PORT,                    // 源端口
            kp->port,                       // 目标端口
            LIBNET_UDP_H,                   // 包大小
            0,                              // 校验和(0表示自动计算)
            NULL,                           // 负载
            0,                              // 负载大小
            kp->l,                          // libnet句柄
            kp->tcpudp);                    // ptag
        if (kp->tcpudp == -1) {
            snprintf(kp->errbuf, sizeof(kp->errbuf),
                    "Can't build UDP header: %s\n", libnet_geterror(kp->l));
            return -1;
        }
        break;
    }

    // 构造IPv4头部
    kp->ip = libnet_build_ipv4(
        packet_size,                            // 总包大小
        0,                                      // 服务类型
        242,                                    // 标识
        0,                                      // 分片偏移
        64,                                     // TTL
        protocol,                               // 传输层协议
        0,                                      // 校验和(0表示自动计算)
        kp->src_ip,                             // 源IP
        kp->dst_ip,                             // 目标IP
        NULL,                                   // 负载
        0,                                      // 负载大小
        kp->l,                                  // libnet句柄
        kp->ip);                                // ptag
    if (kp->ip == -1) {
        snprintf(kp->errbuf, sizeof(kp->errbuf),
                "Can't build IP header: %s\n", libnet_geterror(kp->l));
        return -1;
    }

    return 1;
}

int write_packet(struct knock_pack *kp) {
    int c;

    // 通过libnet发送构造好的数据包
    c = libnet_write(kp->l);
    if (c == -1) {
        snprintf(kp->errbuf, sizeof(kp->errbuf), "libnet_write(): %s\n",
                libnet_geterror(kp->l));
    }
    return c;
}

int receive_packet(struct knock_pack *kp) {
    uint16_t ip_hl;
    time_t start;
    struct libnet_ipv4_hdr *ip;
    struct libnet_tcp_hdr *tcp;
    struct libnet_icmpv4_hdr *icmp;
    struct libnet_udp_hdr *udp;
    struct pcap_pkthdr *pkthdr;
    const uint8_t *pkt_data;
    int ret;

    // 循环捕获数据包直到超时
    for (start = time(NULL); (time(NULL) - start) < kp->to;) {
        // 使用新版pcap_next_ex替代旧的pcap_next
        ret = pcap_next_ex(kp->p, &pkthdr, &pkt_data);
        if (ret == -1) {
            // 发生错误
            continue;
        }
        if (ret == 0) {
            // 超时
            continue;
        }
        if (ret == -2) {
            // 从savefile读取完毕(这里不会发生)
            continue;
        }

        // 保存捕获的数据包指针
        kp->packet = pkt_data;

        // 使用libnet定义的协议头结构，直接转换访问
        // 跳过14字节以太网头
        ip = (struct libnet_ipv4_hdr *)(pkt_data + 14);
        ip_hl = ip->ip_hl << 2;

        switch (ip->ip_p) {
        case IPPROTO_TCP:
            // 如果不是TCP扫描，跳过此包
            if (kp->scan_type != SCAN_TCP) {
                continue;
            }

            // 解析TCP头
            tcp = (struct libnet_tcp_hdr *)(pkt_data + 14 + ip_hl);

            // 检查是否是对我们扫描的响应
            if (ip->ip_src.s_addr == kp->dst_ip &&
                ip->ip_dst.s_addr == kp->src_ip &&
                ntohs(tcp->th_sport) == kp->port &&
                ntohs(tcp->th_dport) == SOURCE_PORT) {

                // 收到SYN-ACK表示端口开放
                if ((tcp->th_flags & TH_SYN) && (tcp->th_flags & TH_ACK)) {
                    return PORT_OPEN;
                }
                // 收到RST表示端口关闭
                if (tcp->th_flags & TH_RST) {
                    return PORT_CLOSED;
                }
            }
            continue;

        case IPPROTO_ICMP:
            // 如果不是UDP扫描，跳过此包
            if (kp->scan_type != SCAN_UDP) {
                continue;
            }

            // 解析ICMP头
            icmp = (struct libnet_icmpv4_hdr *)(pkt_data + 14 + ip_hl);

            // 检查是否是端口不可达消息
            if (icmp->icmp_type != ICMP_UNREACH ||
                icmp->icmp_code != ICMP_UNREACH_PORT) {
                // 不是对我们UDP包的终端响应
                continue;
            }

            // ICMP不可达消息中包含原始IP头和UDP头
            // 跳过: 以太网头 + 外层IP头 + ICMP不可达头
            ip = (struct libnet_ipv4_hdr *)(pkt_data + 14 + ip_hl +
                    LIBNET_ICMPV4_UNREACH_H);

            // 再跳过内层IP头，到达原始UDP头
            udp = (struct libnet_udp_hdr *)(pkt_data + 14 + ip_hl +
                    LIBNET_ICMPV4_UNREACH_H + LIBNET_IPV4_H);

            // 验证这确实是我们发出的包
            if (ip->ip_src.s_addr == kp->src_ip &&
                ip->ip_dst.s_addr == kp->dst_ip &&
                ntohs(udp->uh_dport) == kp->port &&
                ntohs(udp->uh_sport) == SOURCE_PORT) {
                // 收到ICMP端口不可达，表示端口关闭
                return PORT_CLOSED;
            }
            // fall through

        default:
            continue;
        }
    }

    // 超时到达，根据扫描类型判断端口状态
    if (kp->scan_type == SCAN_TCP) {
        switch (kp->scan_subtype) {
        case SCAN_TCP_SYN:
            // 半开TCP扫描超时，假设端口关闭
            return PORT_CLOSED_TIMEDOUT;
        case SCAN_TCP_FIN:
        case SCAN_TCP_XMAS:
            // 隐形TCP扫描超时，假设端口开放
            // (因为关闭的端口通常会响应RST)
            return PORT_OPEN_TIMEDOUT;
        }
    } else {
        // UDP扫描超时，假设端口开放
        // (因为关闭的端口会响应ICMP不可达)
        return PORT_OPEN_TIMEDOUT;
    }

    // 不应到达这里(消除编译器警告)
    return PORT_CLOSED;
}

void cleanup(int signo) {
    loop = 0;
    printf("Interrupt signal caught...\n");
}

void usage(char *name) {
    printf("usage: %s [options] target_host port_list\n"
           "  -h\t\tthis blurb you see right here\n"
           "  -i device\tspecify a device\n"
           "  -T timeout\tseconds to wait for a response\n"
           "  -t scantype\tscan TCP ports "
           "(1 == TCP SYN, 2 == TCP FIN, 3 == TCP XMAS)\n"
           "  -u\t\tscan UDP ports\n", name);
}

/* EOF */
