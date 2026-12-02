# Intentionally Linux-style build: no -lsocket, no -D_QNX_SOURCE.
# qnx-mcp diagnoses this (qnx_port_audit / qnx_compile) and ports it.
# CC=qcc is the only QNX concession, so qnx_compile shows QNX's errors instead of building for Linux.
# NOTE: use ':=' (not '?=') so the QNX compiler overrides make's built-in CC=cc.
ARCH   ?= x86_64
CC     := qcc -Vgcc_nto$(ARCH)
CFLAGS ?= -O2 -Wall

all: ring_server

ring_server: ring_server.c
	$(CC) $(CFLAGS) $< -o $@

clean:
	rm -f ring_server
