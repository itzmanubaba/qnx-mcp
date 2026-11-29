# QNX OS 8.0 port of samples/linux_port_demo (applied by scripts/demo_port_loop.py).
#  - qcc -Vgcc_nto<arch>            QNX SDP 8.0 compiler driver
#  - -D_QNX_SOURCE                  expose QNX extensions (ThreadCtl, pthread_setname_np)
#  - -lsocket                       BSD sockets live in libsocket (io-sock)   [QNX8-SOCK-001]
#  - -lslog2                        structured logging                        [QNX8-SLOG2-008]
ARCH    ?= x86_64
CC      := qcc -Vgcc_nto$(ARCH)
CFLAGS  ?= -O2 -Wall -Wextra -std=gnu11
CFLAGS  += -D_QNX_SOURCE
LDLIBS  := -lsocket -lslog2

all: ring_server

ring_server: ring_server.c
	$(CC) $(CFLAGS) $< -o $@ $(LDLIBS)

clean:
	rm -f ring_server
