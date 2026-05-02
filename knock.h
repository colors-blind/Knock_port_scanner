/*
 *  $Id: knock.h,v 1.1.1.1 2002/03/13 21:01:12 route Exp $
 *
 *  Building Open Source Network Security Tools
 *  knock.h - Port Scanning Technique example code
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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <errno.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <stdbool.h>
#include <stdint.h>

#include <libnet.h>
#include <pcap.h>

#define SNAPLEN         96          // 以太网头 + IP头 + 选项 + TCP/UDP头
#define PROMISC         1           // 混杂模式
#define TIMEOUT         500         // 读超时(毫秒)
#define NETWORK_TIMEOUT 2           // 默认网络超时(秒)

#define SOURCE_PORT     31337       // 源端口

// 端口状态定义
#define PORT_OPEN               0
#define PORT_CLOSED             1
#define PORT_OPEN_TIMEDOUT      2
#define PORT_CLOSED_TIMEDOUT    3

// 扫描类型
#define SCAN_TCP        0           // TCP扫描
#define SCAN_UDP        1           // UDP扫描

// TCP扫描子类型
#define SCAN_TCP_SYN    1           // 半开扫描(SYN)
#define SCAN_TCP_FIN    2           // 隐形FIN扫描
#define SCAN_TCP_XMAS   3           // 隐形XMAS扫描

// 主上下文结构
struct knock_pack {
    pcap_t *p;                      // pcap捕获句柄
    struct pcap_pkthdr h;           // pcap包头结构
    libnet_t *l;                    // libnet句柄
    libnet_ptag_t ip;               // IP头协议标签
    libnet_ptag_t tcpudp;           // TCP或UDP头协议标签
    libnet_plist_t *plist;          // 端口列表链
    uint32_t src_ip;                // 本机IP地址
    uint32_t dst_ip;                // 目标主机IP
    uint8_t flags;                  // 控制标志
    uint8_t to;                     // 数据包读取超时
    uint8_t scan_type;              // 扫描类型: TCP或UDP
    uint8_t scan_subtype;           // TCP扫描子类型
    uint16_t port;                  // 当前扫描的端口
    const uint8_t *packet;          // 捕获的数据包
    uint16_t ports_open;            // 开放的端口数量
    char errbuf[LIBNET_ERRBUF_SIZE]; // 错误缓冲区
};

// 函数声明 - 保持原始声明
struct knock_pack *knock_init(char *, uint8_t, char *, uint8_t, uint8_t,
        uint8_t, char *, char *);
void knock_destroy(struct knock_pack *);
void knock(struct knock_pack *);
int build_packet(struct knock_pack *);
int write_packet(struct knock_pack *);
int receive_packet(struct knock_pack *);
void cleanup(int);
int catch_sig(int, void(*)());
void usage(char *);

/* EOF */
