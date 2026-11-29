ARCH   ?= x86_64
CC     := qcc -Vgcc_nto$(ARCH)
CFLAGS := -O2 -Wall -Wextra -std=gnu11

all: hello_rt

hello_rt: main.c
	$(CC) $(CFLAGS) $< -o $@ -lslog2

clean:
	rm -f hello_rt
