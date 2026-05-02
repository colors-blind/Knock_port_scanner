#   Building Open Source Network Security Tools
#   Knock Makefile - Port Scanning Technique sample code
#
#   Copyright (c) 2002 Mike D. Schiffman <mike@infonexus.com>
#   All rights reserved.
#
#   更新: 支持 C99 标准 + 多线程 (pthread)

srcdir		= .

CC		= gcc
# C99 标准 + 所有警告 + 调试信息 + 多线程支持
# _DEFAULT_SOURCE 替代已弃用的 _BSD_SOURCE
CFLAGS		= -std=c99 -O2 -g -Wall -Wextra -pedantic -D_DEFAULT_SOURCE -pthread
# 某些发行版 libnet 头文件在 /usr/include/libnet 下
# 如果编译找不到 libnet.h，可以取消下面这行的注释
# CFLAGS		+= -I/usr/include/libnet

OBJECTS         = knock.o

# 固定链接库: pcap + net + pthread
# 注意: -pthread 需要同时出现在编译和链接阶段
LIBS		= -lpcap -lnet -pthread

# 如果链接找不到 libnet，请尝试下面这些替代选项：
# 如果是 Ubuntu/Debian 的 libnet1-dev 包，使用 -lnet
# 如果是较老版本，可能需要 -lnet1

.c.o:
	$(CC) -c $(CFLAGS) $<

all: knock

knock: $(OBJECTS)
	$(CC) $(CFLAGS) -o $@ $(OBJECTS) $(LIBS)

clean:
	rm -f *.o *~ *core* knock

# EOF
