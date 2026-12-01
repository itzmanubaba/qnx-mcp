/*
 * Linux ring_server: the input of qnx-mcp's Linux -> QNX OS 8.0 porting demo.
 * samples/linux_port_demo_ported/ring_server.c is its QNX 8.0 port.
 *
 * Written the way Linux code usually is: _GNU_SOURCE, epoll, cpu_set_t +
 * sched_setaffinity(), prctl(PR_SET_NAME), syslog, and a Makefile without -lsocket.
 *
 * Behaviour: binds a UDP socket on 127.0.0.1. A receiver thread ("ring_rx") pins
 * itself to CPU 0, switches to SCHED_RR, and waits on the socket with epoll. The main
 * thread sends N datagrams through loopback, and every hop is logged to syslog.
 * Exit code 0 iff all datagrams were received.
 *
 * Usage: ring_server [-n count] [-i interval_ms] [-H hold_ms] [-p rx_priority]
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

static int g_sock = -1;
static int g_stop_pipe[2] = {-1, -1};
static int g_rx_prio = 15;
static volatile int g_received = 0;

static void sleep_ms(long ms) {
    struct timespec ts = {.tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
    }
}

/* Pin the calling thread to CPU 0 and run it SCHED_RR at the given priority. */
static void make_realtime(int prio) {
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(0, &cpuset);
    if (sched_setaffinity(0, sizeof(cpuset), &cpuset) != 0) {
        syslog(LOG_WARNING, "ring_server: sched_setaffinity failed: %s", strerror(errno));
    }
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = prio;
    int rc = pthread_setschedparam(pthread_self(), SCHED_RR, &sp);
    if (rc != 0) {
        syslog(LOG_WARNING, "ring_server: SCHED_RR priority %d refused (%s), keeping default", prio, strerror(rc));
    }
}

static void *rx_thread(void *arg) {
    (void)arg;
    prctl(PR_SET_NAME, "ring_rx");
    make_realtime(g_rx_prio);

    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) {
        syslog(LOG_ERR, "ring_server: epoll_create1 failed: %s", strerror(errno));
        return NULL;
    }
    struct epoll_event ev = {.events = EPOLLIN, .data.fd = g_sock};
    epoll_ctl(ep, EPOLL_CTL_ADD, g_sock, &ev);
    ev.data.fd = g_stop_pipe[0];
    epoll_ctl(ep, EPOLL_CTL_ADD, g_stop_pipe[0], &ev);

    char buf[256];
    for (int stop = 0; !stop;) {
        struct epoll_event events[2];
        int n = epoll_wait(ep, events, 2, 1000);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            syslog(LOG_ERR, "ring_server: epoll_wait failed: %s", strerror(errno));
            break;
        }
        for (int i = 0; i < n; i++) {
            if (events[i].data.fd == g_stop_pipe[0]) {
                stop = 1; /* shutdown requested by main thread */
            } else if (events[i].data.fd == g_sock) {
                ssize_t len = recv(g_sock, buf, sizeof(buf) - 1, 0);
                if (len > 0) {
                    buf[len] = '\0';
                    g_received++;
                    syslog(LOG_INFO, "ring_server: rx #%d '%s'", g_received, buf);
                }
            }
        }
    }
    close(ep);
    return NULL;
}

int main(int argc, char **argv) {
    int count = 5, interval_ms = 100, hold_ms = 0, opt;
    while ((opt = getopt(argc, argv, "n:i:H:p:")) != -1) {
        switch (opt) {
        case 'n': count = atoi(optarg); break;
        case 'i': interval_ms = atoi(optarg); break;
        case 'H': hold_ms = atoi(optarg); break;
        case 'p': g_rx_prio = atoi(optarg); break;
        default:
            fprintf(stderr, "usage: %s [-n count] [-i interval_ms] [-H hold_ms] [-p rx_priority]\n", argv[0]);
            return 2;
        }
    }

    openlog("ring_server", LOG_PID, LOG_USER);
    prctl(PR_SET_NAME, "ring_main");

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket");
        return 1;
    }
    g_sock = sock;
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

    pthread_t rx;
    int rc = pthread_create(&rx, NULL, rx_thread, NULL);
    if (rc != 0) {
        fprintf(stderr, "pthread_create: %s\n", strerror(rc));
        return 1;
    }
    syslog(LOG_INFO, "ring_server: started pid=%d port=%u cpu=0 count=%d", getpid(), ntohs(addr.sin_port), count);

    int tx = socket(AF_INET, SOCK_DGRAM, 0);
    if (tx < 0) {
        perror("socket(tx)");
        return 1;
    }
    for (int i = 0; i < count; i++) {
        char msg[64];
        int len = snprintf(msg, sizeof(msg), "ring %d", i);
        if (sendto(tx, msg, (size_t)len, 0, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
            syslog(LOG_ERR, "ring_server: sendto failed: %s", strerror(errno));
        }
        sleep_ms(interval_ms);
    }
    for (int waited = 0; g_received < count && waited < 2000; waited += 10) {
        sleep_ms(10);
    }
    if (hold_ms > 0) {
        syslog(LOG_INFO, "ring_server: holding %d ms for inspection", hold_ms);
        sleep_ms(hold_ms);
    }

    (void)!write(g_stop_pipe[1], "x", 1);
    pthread_join(rx, NULL);
    close(tx);
    close(g_sock);
    close(g_stop_pipe[0]);
    close(g_stop_pipe[1]);

    int ok = (g_received == count);
    syslog(ok ? LOG_INFO : LOG_ERR, "ring_server: done sent=%d received=%d", count, g_received);
    printf("ring_server on Linux: port=%u cpu=0 sent=%d received=%d %s\n", ntohs(addr.sin_port), count, g_received,
           ok ? "OK" : "MISMATCH");
    closelog();
    return ok ? 0 : 1;
}
