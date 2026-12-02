/*
 * QNX OS 8.0 port of samples/linux_port_demo/ring_server.c
 *
 * Linux-ism                         -> QNX 8.0 replacement                       (qnx-mcp rule)
 * --------------------------------------------------------------------------------------------
 * <sys/epoll.h>, epoll_create1()    -> POSIX poll() + self-pipe for shutdown      QNX8-EPOLL-002
 * cpu_set_t + sched_setaffinity()   -> ThreadCtl(_NTO_TCTL_RUNMASK, mask), called QNX8-AFFINITY-004
 *                                      by the receiver thread itself
 * prctl(PR_SET_NAME, ...)           -> pthread_setname_np() (visible in pidin)    QNX8-PRCTL-018
 * #define _GNU_SOURCE               -> -D_QNX_SOURCE in the Makefile              QNX8-QNXSOURCE-031
 * (glibc sockets)                   -> link -lsocket (io-sock)                    QNX8-SOCK-001
 * openlog()/syslog()                -> slog2_register() + slog2f(), -lslog2       QNX8-SYSLOG-036,
 *                                                                                 QNX8-SLOG2-008
 *
 * Behaviour: binds a UDP socket on 127.0.0.1. A SCHED_RR priority-15 receiver thread
 * ("ring_rx") pins itself to CPU 0 and poll()s it; the main thread ("ring_main") sends
 * N datagrams through the io-sock loopback, and every hop is logged to slog2 buffer set
 * "ring_server". Exit code 0 iff all datagrams were received.
 *
 * Usage: ring_server [-n count] [-i interval_ms] [-H hold_ms] [-p rx_priority]
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <sys/slog2.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define RUNMASK_CPU0 0x1u

static slog2_buffer_t g_log;
static int g_sock = -1;
static int g_stop_pipe[2] = {-1, -1};
static volatile int g_received = 0;

static void sleep_ms(long ms) {
    struct timespec ts = {.tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
    }
}

static int setup_slog2(void) {
    slog2_buffer_set_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.buffer_set_name = "ring_server";
    cfg.num_buffers = 1;
    cfg.verbosity_level = SLOG2_INFO;
    cfg.buffer_config[0].buffer_name = "ring";
    cfg.buffer_config[0].num_pages = 4;
    return slog2_register(&cfg, &g_log, 0);
}

static void *rx_thread(void *arg) {
    (void)arg;
    pthread_setname_np(pthread_self(), "ring_rx");
    /* QNX8-AFFINITY-004: runmask instead of cpu_set_t/sched_setaffinity(). It pins the calling thread only
     * (threads created later get the inherit mask), so the receiver pins itself, as on Linux. */
    if (ThreadCtl(_NTO_TCTL_RUNMASK, (void *)(uintptr_t)RUNMASK_CPU0) == -1) {
        slog2f(g_log, 11, SLOG2_WARNING, "ring_server: ThreadCtl(RUNMASK) failed: %s", strerror(errno));
    }
    struct pollfd pfds[2] = {
        {.fd = g_sock, .events = POLLIN},
        {.fd = g_stop_pipe[0], .events = POLLIN},
    };
    char buf[256];
    for (;;) {
        int n = poll(pfds, 2, 1000);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            slog2f(g_log, 10, SLOG2_ERROR, "ring_server: poll failed: %s", strerror(errno));
            break;
        }
        if (n == 0) {
            continue; /* timeout: nothing to do, keep waiting */
        }
        if (pfds[1].revents & POLLIN) {
            break; /* shutdown requested by main thread */
        }
        if (pfds[0].revents & POLLIN) {
            ssize_t len = recv(g_sock, buf, sizeof(buf) - 1, 0);
            if (len > 0) {
                buf[len] = '\0';
                g_received++;
                slog2f(g_log, 2, SLOG2_INFO, "ring_server: rx #%d '%s'", g_received, buf);
            }
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    int count = 5, interval_ms = 100, hold_ms = 0, rx_prio = 15, opt;
    while ((opt = getopt(argc, argv, "n:i:H:p:")) != -1) {
        switch (opt) {
        case 'n': count = atoi(optarg); break;
        case 'i': interval_ms = atoi(optarg); break;
        case 'H': hold_ms = atoi(optarg); break;
        case 'p': rx_prio = atoi(optarg); break;
        default:
            fprintf(stderr, "usage: %s [-n count] [-i interval_ms] [-H hold_ms] [-p rx_priority]\n", argv[0]);
            return 2;
        }
    }

    if (setup_slog2() == -1) {
        fprintf(stderr, "slog2_register failed: %s\n", strerror(errno));
        return 1;
    }
    pthread_setname_np(pthread_self(), "ring_main");

    g_sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (g_sock < 0) {
        perror("socket");
        return 1;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    socklen_t alen = sizeof(addr);
    if (bind(g_sock, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        getsockname(g_sock, (struct sockaddr *)&addr, &alen) < 0) {
        perror("bind/getsockname");
        return 1;
    }
    if (pipe(g_stop_pipe) < 0) {
        perror("pipe");
        return 1;
    }

    /* Receiver at an explicit real-time priority (visible as e.g. "15r" in pidin). */
    pthread_attr_t attr;
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = rx_prio;
    pthread_attr_init(&attr);
    pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED);
    pthread_attr_setschedpolicy(&attr, SCHED_RR);
    pthread_attr_setschedparam(&attr, &sp);
    pthread_t rx;
    int rc = pthread_create(&rx, &attr, rx_thread, NULL);
    if (rc != 0) {
        slog2f(g_log, 12, SLOG2_WARNING, "ring_server: explicit priority %d refused (%s), inheriting", rx_prio,
               strerror(rc));
        rc = pthread_create(&rx, NULL, rx_thread, NULL);
    }
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        fprintf(stderr, "pthread_create: %s\n", strerror(rc));
        return 1;
    }

    slog2f(g_log, 1, SLOG2_INFO, "ring_server: started pid=%d port=%u runmask=0x%x count=%d", getpid(),
           ntohs(addr.sin_port), RUNMASK_CPU0, count);

    int tx = socket(AF_INET, SOCK_DGRAM, 0);
    if (tx < 0) {
        perror("socket(tx)");
        return 1;
    }
    for (int i = 0; i < count; i++) {
        char msg[64];
        int len = snprintf(msg, sizeof(msg), "ring %d", i);
        if (sendto(tx, msg, (size_t)len, 0, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
            slog2f(g_log, 13, SLOG2_ERROR, "ring_server: sendto failed: %s", strerror(errno));
        }
        sleep_ms(interval_ms);
    }
    for (int waited = 0; g_received < count && waited < 2000; waited += 10) {
        sleep_ms(10);
    }
    if (hold_ms > 0) {
        slog2f(g_log, 3, SLOG2_INFO, "ring_server: holding %d ms for inspection", hold_ms);
        sleep_ms(hold_ms);
    }

    (void)!write(g_stop_pipe[1], "x", 1);
    pthread_join(rx, NULL);
    close(tx);
    close(g_sock);
    close(g_stop_pipe[0]);
    close(g_stop_pipe[1]);

    int ok = (g_received == count);
    slog2f(g_log, 4, ok ? SLOG2_INFO : SLOG2_ERROR, "ring_server: done sent=%d received=%d", count, g_received);
    printf("ring_server on QNX: port=%u runmask=0x%x sent=%d received=%d %s\n", ntohs(addr.sin_port), RUNMASK_CPU0,
           count, g_received, ok ? "OK" : "MISMATCH");
    return ok ? 0 : 1;
}
