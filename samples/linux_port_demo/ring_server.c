/*
 * Intentional Linux-isms demo target for qnx-mcp autonomous porting workflow.
 * Contains: <sys/epoll.h>, cpu_set_t / sched_setaffinity, and missing -lsocket link flag.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(0, &cpuset);
    sched_setaffinity(0, sizeof(cpuset), &cpuset);

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket");
        return 1;
    }

    int ep = epoll_create1(0);
    if (ep < 0) {
        perror("epoll_create1");
        close(sock);
        return 1;
    }

    printf("ring_server initialized (sock=%d, ep=%d)\n", sock, ep);
    close(ep);
    close(sock);
    return 0;
}
