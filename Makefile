#   Building Open Source Network Security Tools
#   Knock Makefile - Port Scanning Technique sample code
#
#   Copyright (c) 2002 Mike D. Schiffman <mike@infonexus.com>
#   All rights reserved.
#
#   更新: 支持 C99 标准, 使用 pkg-config 检测依赖

srcdir		= .

CC		= gcc
# C99 标准 + 所有警告 + 调试信息
CFLAGS		= -std=c99 -O2 -g -Wall -Wextra -pedantic -D_BSD_SOURCE
# 使用 pkg-config 获取编译和链接标志
CFLAGS		+= $(shell pkg-config --cflags libnet)
LDFLAGS		= $(shell pkg-config --libs-only-L libnet)
LIBS		= -lpcap $(shell pkg-config --libs-only-l libnet)

OBJECTS         = knock.o

.c.o:
	$(CC) -c $(CFLAGS) $<

all: knock

knock: $(OBJECTS)
	$(CC) $(CFLAGS) -o $@ $(OBJECTS) $(LDFLAGS) $(LIBS)

clean:
	rm -f *.o *~ *core* knock

# EOF
