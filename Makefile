#   Building Open Source Network Security Tools
#   Knock Makefile - Port Scanning Technique sample code
#
#   Copyright (c) 2002 Mike D. Schiffman <mike@infonexus.com>
#   All rights reserved.
#
#   更新: 支持 C99 标准, 使用固定链接库

srcdir		= .

CC		= gcc
# C99 标准 + 所有警告 + 调试信息
CFLAGS		= -std=c99 -O2 -g -Wall -Wextra -pedantic -D_BSD_SOURCE
# 某些发行版 libnet 头文件在 /usr/include/libnet 下
# 如果编译找不到 libnet.h，可以取消下面这行的注释
# CFLAGS		+= -I/usr/include/libnet

OBJECTS         = knock.o

# 固定链接库: pcap + net (注意: 某些系统可能需要 -lnet1 或其他名称)
LIBS		= -lpcap -lnet

# 如果链接找不到 libnet，请尝试下面这些替代选项：
# 如果是 Ubuntu/Debian 的 libnet1-dev 包，使用 -lnet
# 如果是较老版本，可能需要 -lnet1
# 如果 /usr/lib 下是 libnet.so，直接用 -lnet

.c.o:
	$(CC) -c $(CFLAGS) $<

all: knock

knock: $(OBJECTS)
	$(CC) $(CFLAGS) -o $@ $(OBJECTS) $(LIBS)

clean:
	rm -f *.o *~ *core* knock

# EOF
