/*
 * Native QNX OS 8.0 CMake + C++17 (libc++) + io-sock + slog2 sample.
 * Built with qnx-mcp's generated toolchain (toolchains/qnx800-x86_64.cmake or aarch64le).
 */
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <netinet/in.h>
#include <string>
#include <sys/neutrino.h>
#include <sys/slog2.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#ifndef _LIBCPP_VERSION
#define _LIBCPP_VERSION 0L
#endif

static bool udp_loopback_echo(const std::string &payload) {
    int rx = socket(AF_INET, SOCK_DGRAM, 0);
    int tx = socket(AF_INET, SOCK_DGRAM, 0);
    if (rx < 0 || tx < 0) {
        if (rx >= 0) close(rx);
        if (tx >= 0) close(tx);
        return false;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    socklen_t alen = sizeof(addr);
    if (bind(rx, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0 ||
        getsockname(rx, reinterpret_cast<sockaddr *>(&addr), &alen) < 0) {
        close(rx);
        close(tx);
        return false;
    }

    ssize_t sent = sendto(tx, payload.data(), payload.size(), 0,
                          reinterpret_cast<const sockaddr *>(&addr), sizeof(addr));
    std::vector<char> buf(payload.size() + 1, '\0');
    ssize_t got = (sent > 0) ? recv(rx, buf.data(), payload.size(), 0) : -1;
    close(rx);
    close(tx);
    return got == static_cast<ssize_t>(payload.size()) && std::string(buf.data(), payload.size()) == payload;
}

int main() {
    slog2_buffer_t log_buf = nullptr;
    slog2_buffer_set_config_t cfg{};
    cfg.num_buffers = 1;
    cfg.buffer_set_name = "qnx_cmake_cxx";
    cfg.verbosity_level = SLOG2_INFO;
    cfg.buffer_config[0].buffer_name = "main";
    cfg.buffer_config[0].num_pages = 2;
    slog2_register(&cfg, &log_buf, 0);

    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    bool echo_ok = udp_loopback_echo("qnx-cmake-cxx");
    long libcxx_ver = static_cast<long>(_LIBCPP_VERSION);

    slog2f(log_buf, 1, echo_ok ? SLOG2_INFO : SLOG2_ERROR,
           "cmake_cxx_demo verified: nto=%d libcxx=%ld cpus=%ld udp_echo=%s",
           _NTO_VERSION, libcxx_ver, cpus, echo_ok ? "OK" : "FAIL");
    std::cout << "QNX 8.0 CMake C++17 OK: nto=" << _NTO_VERSION
              << " libcxx=" << libcxx_ver
              << " cpus=" << cpus
              << " udp_echo=" << (echo_ok ? "OK" : "FAIL") << "\n";
    return echo_ok ? 0 : 1;
}
