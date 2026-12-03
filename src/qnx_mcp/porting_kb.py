"""Curated Linux-to-QNX OS 8.0 Porting Knowledge Base and Static Auditor.

Every rule is written for **QNX OS 8.0 / SDP 8.0** specifically:

* networking is ``io-sock`` (FreeBSD-derived stack; ``io-pkt`` is gone) and the
  BSD socket API lives in ``libsocket``;
* Adaptive Partitioning (APS) was removed — use priorities, ``SCHED_SPORADIC``
  and runmasks;
* the compiler driver is ``qcc``/``q++`` with ``-Vgcc_ntox86_64`` or
  ``-Vgcc_ntoaarch64le``.

Each rule carries an optional ``source_pattern`` (matched line-by-line against
C/C++ sources or build files by :func:`audit_directory`) and an optional
``diag_pattern`` (matched against qcc/ld output by :func:`match_diagnostics`).
``example`` / ``diag_example`` are known-positive inputs, used by the unit tests
so that every rule is proven to fire.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path

CATEGORIES = (
    "networking",
    "event-loop",
    "scheduling",
    "memory-libc",
    "signals-timers",
    "ipc-system",
    "build-system",
)

SEVERITIES = ("error", "warning", "info")


@dataclass(frozen=True)
class PortingRule:
    id: str
    title: str
    category: str
    severity: str
    explanation: str
    qnx8_fix: str
    source_pattern: str | None = None
    diag_pattern: str | None = None
    applies_to: tuple[str, ...] = ("source",)  # "source" and/or "build"
    keywords: tuple[str, ...] = ()
    example: str = ""
    diag_example: str = ""
    fix_snippet: str = ""
    docs: str = ""
    match_strings: bool = False  # True: also match inside C string literals (e.g. "/proc/...")

    @property
    def pattern(self) -> str:
        """Back-compat: the primary pattern of the rule."""
        return self.source_pattern or self.diag_pattern or ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["applies_to"] = list(self.applies_to)
        d["keywords"] = list(self.keywords)
        return d


R = PortingRule  # brevity in the table below

PORTING_RULES: list[PortingRule] = [
    # ------------------------------------------------------------------ networking
    R(
        id="QNX8-SOCK-001",
        title="Missing -lsocket linker flag for QNX io-sock",
        category="networking",
        severity="error",
        explanation=(
            "On Linux the BSD socket API is part of glibc. On QNX OS 8.0 socket(), bind(), "
            "getaddrinfo() etc. live in libsocket, the client library for the io-sock network "
            "stack, so links fail with 'undefined reference to socket'."
        ),
        qnx8_fix="Add `-lsocket` to LDLIBS/LDFLAGS, or `target_link_libraries(<tgt> PRIVATE socket)` in CMake.",
        diag_pattern=(
            r"undefined reference to [`'\"]?(socket|bind|listen|accept4?|connect|recv|recvfrom|recvmsg|send|"
            r"sendto|sendmsg|setsockopt|getsockopt|getaddrinfo|freeaddrinfo|gai_strerror|getnameinfo|"
            r"gethostbyname|inet_pton|inet_ntop|inet_addr|inet_ntoa|getifaddrs|if_nametoindex|shutdown)\b"
        ),
        keywords=("io-sock", "libsocket", "-lsocket", "socket", "linker", "undefined reference"),
        diag_example="ring_server.c:(.text.startup+0x3a): undefined reference to `socket'",
        fix_snippet="LDLIBS += -lsocket",
    ),
    R(
        id="QNX8-EPOLL-002",
        title="Linux epoll API is not available on QNX 8.0",
        category="event-loop",
        severity="error",
        explanation=(
            "QNX OS 8.0 does not implement epoll_create/epoll_ctl/epoll_wait or <sys/epoll.h>. "
            "POSIX poll()/select() work on sockets, pipes and resource-manager fds."
        ),
        qnx8_fix=(
            "Replace epoll with POSIX poll() (or select()). For QNX-native designs use ionotify() with "
            "a SIGEV_PULSE event and a MsgReceive() loop on a channel."
        ),
        source_pattern=r"(<sys/epoll\.h>|\bepoll_(create1?|ctl|wait|pwait)\b|\bEPOLL(IN|OUT|ERR|HUP|ET|_CTL_\w+)\b)",
        diag_pattern=r"(sys/epoll\.h|epoll_create1?|epoll_ctl|epoll_wait)",
        keywords=("epoll", "event loop", "poll", "select", "ionotify"),
        example="#include <sys/epoll.h>",
        diag_example="ring_server.c:11:10: fatal error: sys/epoll.h: No such file or directory",
        fix_snippet=("struct pollfd pfd = { .fd = sock, .events = POLLIN };\nint n = poll(&pfd, 1, timeout_ms);"),
    ),
    R(
        id="QNX8-APS-003",
        title="Adaptive Partitioning (APS) was removed in QNX OS 8.0",
        category="scheduling",
        severity="error",
        explanation=(
            "QNX OS 8.0 ships a new multicore-scalable microkernel scheduler and drops the QNX 7.x "
            "Adaptive Partitioning Scheduler: <sys/sched_aps.h>, SchedCtl(SCHED_APS_*) and the "
            "aps utility are not available."
        ),
        qnx8_fix=(
            "Budget CPU with thread priorities (SCHED_FIFO/SCHED_RR), SCHED_SPORADIC for bounded "
            "execution budgets, and runmasks (ThreadCtl(_NTO_TCTL_RUNMASK, ...)) to reserve cores."
        ),
        source_pattern=r"(<sys/sched_aps\.h>|\bSCHED_APS_\w+|\bsched_aps_\w+|\bAPS_\w+_PARTITION\b)",
        diag_pattern=r"(sys/sched_aps\.h|SCHED_APS_\w+)",
        keywords=("aps", "adaptive partitioning", "partition", "sched_aps", "SCHED_APS", "budget", "sporadic"),
        example="SchedCtl(SCHED_APS_CREATE_PARTITION, &cp, sizeof(cp));",
        diag_example="part.c:4:10: fatal error: sys/sched_aps.h: No such file or directory",
    ),
    R(
        id="QNX8-AFFINITY-004",
        title="Linux CPU affinity API (cpu_set_t) differs on QNX 8.0",
        category="scheduling",
        severity="error",
        explanation=(
            "QNX has no sched_setaffinity()/pthread_setaffinity_np()/cpu_set_t. Thread affinity is a "
            "runmask bitmask set with ThreadCtl(); an inherit mask controls child threads."
        ),
        qnx8_fix=(
            "#include <sys/neutrino.h> and call ThreadCtl(_NTO_TCTL_RUNMASK, (void *)(uintptr_t)mask) "
            "for the calling thread, or _NTO_TCTL_RUNMASK_GET_AND_SET_INHERIT with a struct _thread_runmask "
            "(RMSK_SET()) to also set the inherit mask."
        ),
        source_pattern=(
            r"\b(sched_setaffinity|sched_getaffinity|pthread_setaffinity_np|pthread_getaffinity_np|"
            r"pthread_attr_setaffinity_np|cpu_set_t|CPU_SET|CPU_ZERO)\b"
        ),
        diag_pattern=r"\b(sched_setaffinity|pthread_setaffinity_np|cpu_set_t|CPU_ZERO)\b",
        keywords=("affinity", "cpu", "core", "runmask", "pin", "cpu_set_t", "ThreadCtl"),
        example="sched_setaffinity(0, sizeof(cpuset), &cpuset);",
        diag_example="ring_server.c:15:5: error: unknown type name 'cpu_set_t'",
        fix_snippet='if (ThreadCtl(_NTO_TCTL_RUNMASK, (void *)(uintptr_t)0x1) == -1) perror("ThreadCtl");',
    ),
    R(
        id="QNX8-EVENTFD-005",
        title="Linux eventfd() is not available on QNX 8.0",
        category="event-loop",
        severity="error",
        explanation=(
            "<sys/eventfd.h> is Linux-only. QNX offers pulses (small, non-blocking kernel messages) "
            "and POSIX primitives for cross-thread wakeups."
        ),
        qnx8_fix=(
            "Inside a poll() loop use the self-pipe trick (pipe() + write 1 byte). In a QNX-native "
            "MsgReceive() loop use ChannelCreate() + ConnectAttach() + MsgSendPulse()."
        ),
        source_pattern=r"(<sys/eventfd\.h>|\beventfd\s*\(|\bEFD_(NONBLOCK|CLOEXEC|SEMAPHORE)\b)",
        diag_pattern=r"(sys/eventfd\.h|implicit declaration of function '?eventfd)",
        keywords=("eventfd", "wakeup", "pulse", "self-pipe", "notification"),
        example="int efd = eventfd(0, EFD_NONBLOCK);",
        diag_example="loop.c:3:10: fatal error: sys/eventfd.h: No such file or directory",
    ),
    R(
        id="QNX8-EXECINFO-006",
        title="glibc <execinfo.h> backtrace() is not present on QNX 8.0",
        category="memory-libc",
        severity="warning",
        explanation=(
            "backtrace()/backtrace_symbols() are glibc extensions. QNX ships its own unwinder library "
            "with <backtrace.h> and libbacktrace."
        ),
        qnx8_fix="Guard with #ifdef __QNX__ and use bt_get_backtrace()/bt_sprn_memmap() from <backtrace.h>, linking -lbacktrace.",
        source_pattern=r"(<execinfo\.h>|\bbacktrace_symbols(_fd)?\s*\()",
        diag_pattern=r"(execinfo\.h|backtrace_symbols)",
        keywords=("backtrace", "execinfo", "stack trace", "crash", "unwind"),
        example="#include <execinfo.h>",
        diag_example="crash.c:2:10: fatal error: execinfo.h: No such file or directory",
    ),
    R(
        id="QNX8-TCPCORK-007",
        title="Linux TCP_CORK / MSG_MORE have no io-sock equivalent by that name",
        category="networking",
        severity="warning",
        explanation=(
            "io-sock is FreeBSD-derived: the 'hold partial frames' option is TCP_NOPUSH, and MSG_MORE does not exist."
        ),
        qnx8_fix="Use TCP_NOPUSH under #ifdef __QNX__ (setsockopt(fd, IPPROTO_TCP, TCP_NOPUSH, &on, sizeof on)); drop MSG_MORE or use writev().",
        source_pattern=r"\b(TCP_CORK|MSG_MORE)\b",
        diag_pattern=r"'(TCP_CORK|MSG_MORE)' undeclared",
        keywords=("tcp_cork", "msg_more", "tcp_nopush", "nagle", "io-sock"),
        example="setsockopt(fd, IPPROTO_TCP, TCP_CORK, &on, sizeof(on));",
        diag_example="net.c:40:31: error: 'TCP_CORK' undeclared (first use in this function)",
    ),
    R(
        id="QNX8-SLOG2-008",
        title="Missing -lslog2 linker flag",
        category="build-system",
        severity="error",
        explanation="QNX structured logging (slog2_register, slog2f, slog2c) lives in libslog2, not libc.",
        qnx8_fix="Add `-lslog2` to LDLIBS (CMake: target_link_libraries(<tgt> PRIVATE slog2)).",
        diag_pattern=r"undefined reference to [`'\"]?slog2\w*",
        keywords=("slog2", "logging", "slog2info", "-lslog2", "linker", "slog2f", "slog2_register"),
        diag_example="main.c:(.text+0x51): undefined reference to `slog2_register'",
        fix_snippet=("# Makefile\nLDLIBS += -lslog2\n# CMake\ntarget_link_libraries(myapp PRIVATE slog2)"),
    ),
    R(
        id="QNX8-REUSEPORT-009",
        title="SO_REUSEPORT has BSD (not Linux) semantics on io-sock",
        category="networking",
        severity="info",
        explanation=(
            "On Linux SO_REUSEPORT load-balances incoming connections across sockets. In the "
            "FreeBSD-derived io-sock stack SO_REUSEPORT only permits duplicate binds; FreeBSD's "
            "load-balancing variant is SO_REUSEPORT_LB."
        ),
        qnx8_fix=(
            "Do not rely on kernel load-balancing: use one listening socket with a worker pool, or "
            "check <sys/socket.h> in your SDP for SO_REUSEPORT_LB and test the behaviour on target."
        ),
        source_pattern=r"\bSO_REUSEPORT\b",
        keywords=("so_reuseport", "reuseport", "load balancing", "listen", "io-sock"),
        example="setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);",
    ),
    R(
        id="QNX8-AFUNIX-010",
        title="Linux-only AF_UNIX features: abstract namespace and SO_PEERCRED",
        category="networking",
        severity="warning",
        explanation=(
            "AF_UNIX sockets work on QNX 8.0 with filesystem paths, but Linux abstract-namespace "
            "addresses (sun_path[0] == '\\0') and the SO_PEERCRED/struct ucred credential API are Linux-specific."
        ),
        qnx8_fix=(
            "Bind to a real path (e.g. /dev/shmem/<app>.sock or /data/run/<app>.sock) and unlink() it on "
            "start; obtain peer credentials with the BSD-style getpeereid() / LOCAL_PEERCRED instead of SO_PEERCRED."
        ),
        source_pattern=r"(\bSO_PEERCRED\b|\bstruct\s+ucred\b|sun_path\s*\[\s*0\s*\]\s*=\s*'\\0'|\bsun_path\s*\+\s*1\b)",
        keywords=("af_unix", "unix socket", "abstract", "so_peercred", "ucred", "local socket"),
        example="getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len);",
    ),
    R(
        id="QNX8-NETLINK-011",
        title="<linux/*> headers, AF_NETLINK and AF_PACKET are not available",
        category="networking",
        severity="error",
        explanation=(
            "Kernel UAPI headers under <linux/...>, netlink sockets and AF_PACKET raw sockets are Linux "
            "kernel interfaces. io-sock follows FreeBSD: routing sockets, getifaddrs() and BPF."
        ),
        qnx8_fix=(
            "Enumerate interfaces with getifaddrs() (+ -lsocket), watch link/route changes with an "
            "AF_ROUTE routing socket, and capture/inject frames through BPF (/dev/bpf)."
        ),
        source_pattern=r"(<linux/[\w/]+\.h>|\bAF_NETLINK\b|\bAF_PACKET\b|\bPF_PACKET\b|\bNETLINK_ROUTE\b)",
        diag_pattern=r"linux/[\w/]+\.h: No such file",
        keywords=("netlink", "af_packet", "linux headers", "raw socket", "bpf", "getifaddrs", "route"),
        example="int nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);",
        diag_example="mon.c:5:10: fatal error: linux/netlink.h: No such file or directory",
    ),
    R(
        id="QNX8-IOPKT-012",
        title="io-pkt (QNX 7.x network stack) was replaced by io-sock in QNX 8.0",
        category="networking",
        severity="error",
        explanation=(
            "Startup scripts, buildfiles and docs that launch io-pkt-v4/io-pkt-v6-hc or load devnp-*.so "
            "drivers target QNX 7.x. QNX 8.0 runs io-sock with devs-*.so drivers."
        ),
        qnx8_fix=(
            "Start io-sock with the devs-*.so driver for your NIC (for QEMU virtio-net, copy the io-sock line "
            "from the startup script mkqnximage generates) and configure interfaces with ifconfig/dhcpcd."
        ),
        source_pattern=r"\b(io-pkt(-v4|-v6)?(-hc)?|devnp-[\w.-]+\.so|lsm-[\w.-]+\.so)\b",
        applies_to=("source", "build"),
        keywords=("io-pkt", "io-sock", "network stack", "devnp", "driver", "qnx 7"),
        example="io-pkt-v6-hc -d e1000",
    ),
    # ------------------------------------------------------------------ event loop / fds
    R(
        id="QNX8-SIGNALFD-013",
        title="signalfd() is Linux-only",
        category="event-loop",
        severity="error",
        explanation="<sys/signalfd.h> does not exist on QNX 8.0; signals cannot be read from a file descriptor.",
        qnx8_fix=(
            "Block the signals with pthread_sigmask() and handle them in a dedicated thread with "
            "sigwaitinfo(); forward to a poll() loop through a self-pipe, or to a channel via MsgSendPulse()."
        ),
        source_pattern=r"(<sys/signalfd\.h>|\bsignalfd\s*\(|\bstruct\s+signalfd_siginfo\b)",
        diag_pattern=r"sys/signalfd\.h",
        keywords=("signalfd", "signal", "sigwaitinfo", "event loop"),
        example="int sfd = signalfd(-1, &mask, SFD_NONBLOCK);",
        diag_example="sig.c:2:10: fatal error: sys/signalfd.h: No such file or directory",
    ),
    R(
        id="QNX8-TIMERFD-014",
        title="timerfd_create() is Linux-only",
        category="event-loop",
        severity="error",
        explanation="<sys/timerfd.h> is not available on QNX 8.0. POSIX timers are, and can deliver QNX pulses.",
        qnx8_fix=(
            "Use timer_create(CLOCK_MONOTONIC, &ev, &tid) with SIGEV_PULSE_INIT(&ev, coid, prio, code, 0) "
            "and receive expirations with MsgReceivePulse(); in a poll() loop, derive the poll timeout "
            "from the next deadline instead."
        ),
        source_pattern=r"(<sys/timerfd\.h>|\btimerfd_(create|settime|gettime)\b|\bTFD_(NONBLOCK|CLOEXEC|TIMER_ABSTIME)\b)",
        diag_pattern=r"(sys/timerfd\.h|timerfd_create)",
        keywords=("timerfd", "timer", "periodic", "timer_create", "pulse", "event loop"),
        example="int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);",
        diag_example="tick.c:2:10: fatal error: sys/timerfd.h: No such file or directory",
        fix_snippet=(
            "struct sigevent ev; SIGEV_PULSE_INIT(&ev, coid, SIGEV_PULSE_PRIO_INHERIT, PULSE_TICK, 0);\n"
            "timer_t t; timer_create(CLOCK_MONOTONIC, &ev, &t);"
        ),
    ),
    R(
        id="QNX8-INOTIFY-015",
        title="inotify: Linux semantics are not guaranteed on QNX filesystems",
        category="event-loop",
        severity="warning",
        explanation=(
            "Code using <sys/inotify.h> assumes the Linux kernel's VFS-wide change notification. On QNX, "
            "filesystems are user-space resource managers and change notification depends on what the "
            "specific filesystem supports."
        ),
        qnx8_fix=(
            "Verify inotify behaviour for your target filesystem on QNX 8.0 hardware/QEMU before relying on "
            "it; keep a fallback that polls stat() mtimes, or have the producer notify the consumer explicitly "
            "(pulse/message)."
        ),
        source_pattern=r"(<sys/inotify\.h>|\binotify_(init1?|add_watch|rm_watch)\b)",
        keywords=("inotify", "file watch", "notify", "filesystem events"),
        example="int ifd = inotify_init1(IN_NONBLOCK);",
    ),
    # ------------------------------------------------------------------ scheduling
    R(
        id="QNX8-SCHEDPOL-016",
        title="SCHED_BATCH / SCHED_IDLE / SCHED_DEADLINE are Linux-only policies",
        category="scheduling",
        severity="error",
        explanation=(
            "QNX OS 8.0 supports SCHED_FIFO, SCHED_RR, SCHED_SPORADIC and SCHED_OTHER (round-robin "
            "on QNX). Linux's batch, idle and EDF deadline policies do not exist."
        ),
        qnx8_fix=(
            "Map background work to a low SCHED_RR/SCHED_OTHER priority (e.g. 5-9), and deadline/budgeted "
            "work to SCHED_SPORADIC (sched_ss_low_priority, sched_ss_repl_period, sched_ss_init_budget)."
        ),
        source_pattern=r"\b(SCHED_BATCH|SCHED_IDLE|SCHED_DEADLINE|sched_setattr|struct\s+sched_attr)\b",
        diag_pattern=r"'(SCHED_BATCH|SCHED_IDLE|SCHED_DEADLINE)' undeclared",
        keywords=("sched_batch", "sched_idle", "sched_deadline", "policy", "sporadic", "scheduling"),
        example="struct sched_param sp = {0}; sched_setscheduler(0, SCHED_IDLE, &sp);",
        diag_example="bg.c:9:30: error: 'SCHED_IDLE' undeclared (first use in this function)",
    ),
    R(
        id="QNX8-PRIO-017",
        title="nice()/setpriority() and Linux priority ranges do not map to QNX priorities",
        category="scheduling",
        severity="warning",
        explanation=(
            "QNX threads have priorities 1-255 (0 is the idle thread) for all policies. Unprivileged "
            "processes are capped (63 by default); higher priorities need the PROCMGR_AID_PRIORITY "
            "ability. Linux nice values (-20..19) have no direct effect on QNX real-time scheduling."
        ),
        qnx8_fix=(
            "Set explicit priorities with pthread_setschedparam()/pthread_attr_setschedparam() "
            "(+ PTHREAD_EXPLICIT_SCHED), using sched_get_priority_min/max(); grant abilities via procmgr_ability() "
            "or run as root on the target."
        ),
        source_pattern=r"(\bsetpriority\s*\(\s*PRIO_|\bnice\s*\(\s*-?\d+\s*\)|\bSCHED_RESET_ON_FORK\b)",
        keywords=("nice", "priority", "setpriority", "real-time", "pthread_setschedparam", "procmgr_ability"),
        example="setpriority(PRIO_PROCESS, 0, -5);",
    ),
    R(
        id="QNX8-PRCTL-018",
        title="prctl() is Linux-only (thread naming, death signals, capabilities)",
        category="scheduling",
        severity="error",
        explanation=(
            "<sys/prctl.h> does not exist on QNX. Thread names, parent-death signals and Linux "
            "capabilities all have different QNX mechanisms."
        ),
        qnx8_fix=(
            "PR_SET_NAME -> pthread_setname_np(pthread_self(), name) (visible in pidin); "
            "capabilities -> procmgr_ability(); PR_SET_PDEATHSIG -> monitor the parent explicitly "
            "(e.g. a channel connection or pulse on exit)."
        ),
        source_pattern=r"(<sys/prctl\.h>|\bprctl\s*\(|\bPR_SET_(NAME|PDEATHSIG|DUMPABLE)\b|<sys/capability\.h>)",
        diag_pattern=r"sys/prctl\.h",
        keywords=("prctl", "thread name", "pr_set_name", "capabilities", "pdeathsig", "pthread_setname_np"),
        example='prctl(PR_SET_NAME, "worker", 0, 0, 0);',
        diag_example="thr.c:4:10: fatal error: sys/prctl.h: No such file or directory",
        fix_snippet='pthread_setname_np(pthread_self(), "worker");',
    ),
    # ------------------------------------------------------------------ memory / libc
    R(
        id="QNX8-MALLOC-019",
        title="glibc-only allocator controls: malloc_trim(), mallinfo2(), malloc_stats()",
        category="memory-libc",
        severity="warning",
        explanation=(
            "malloc_trim(), mallinfo2() and malloc_stats() are glibc extensions. QNX's allocator has its own "
            "mallopt() options and mallinfo() layout."
        ),
        qnx8_fix=(
            "Guard calls with #ifdef __GLIBC__; on QNX use mallinfo()/mallopt() as documented for QNX 8.0, "
            "and inspect process memory from the target with `pidin -p <pid> mem`."
        ),
        source_pattern=r"\b(malloc_trim|mallinfo2|malloc_stats|malloc_info)\s*\(",
        diag_pattern=r"implicit declaration of function '?(malloc_trim|mallinfo2|malloc_stats)",
        keywords=("malloc_trim", "mallinfo", "mallinfo2", "allocator", "heap", "memory"),
        example="malloc_trim(0);",
        diag_example="mem.c:22:5: warning: implicit declaration of function 'malloc_trim'",
    ),
    R(
        id="QNX8-ENDIAN-020",
        title="<endian.h>/<byteswap.h> helpers (htobe32, bswap_32) may not be available",
        category="memory-libc",
        severity="warning",
        explanation=(
            "glibc's <endian.h>/<byteswap.h> macros are not part of POSIX. QNX provides byte-order "
            "helpers in <gulliver.h> (ENDIAN_BE32(), ENDIAN_LE16(), ENDIAN_SWAP32(), ...)."
        ),
        qnx8_fix=(
            "Under #ifdef __QNX__ include <gulliver.h> and map htobe32->ENDIAN_BE32, le16toh->ENDIAN_LE16, "
            "bswap_32->ENDIAN_SWAP32; or use htonl()/ntohl() for network order."
        ),
        source_pattern=r"(<endian\.h>|<byteswap\.h>|\bbswap_(16|32|64)\s*\(|\b(htobe|htole|be|le)(16|32|64)(toh)?\s*\()",
        diag_pattern=r"(endian\.h|byteswap\.h): No such file",
        keywords=("endian", "byteswap", "htobe32", "bswap", "gulliver", "byte order"),
        example="#include <endian.h>",
        diag_example="codec.c:3:10: fatal error: byteswap.h: No such file or directory",
    ),
    R(
        id="QNX8-MEMFD-021",
        title="memfd_create() is Linux-only",
        category="memory-libc",
        severity="error",
        explanation="Anonymous memory file descriptors are a Linux syscall. QNX supports anonymous POSIX shared memory objects.",
        qnx8_fix=(
            "Use shm_open(SHM_ANON, O_RDWR | O_CREAT, 0600) + ftruncate() + mmap(); to share it with another "
            "process, pass a handle created with shm_create_handle()."
        ),
        source_pattern=r"\b(memfd_create|MFD_CLOEXEC|MFD_ALLOW_SEALING|F_ADD_SEALS)\b",
        diag_pattern=r"implicit declaration of function '?memfd_create",
        keywords=("memfd", "shared memory", "shm_open", "shm_anon", "anonymous"),
        example='int fd = memfd_create("ring", MFD_CLOEXEC);',
        diag_example="shm.c:11:14: warning: implicit declaration of function 'memfd_create'",
    ),
    R(
        id="QNX8-GETTID-022",
        title="gettid() / syscall(SYS_gettid) are Linux idioms",
        category="memory-libc",
        severity="warning",
        explanation=(
            "On QNX a pthread_t *is* the kernel thread ID within the process (the 'tid' column of pidin), "
            "and there is no generic syscall() entry point."
        ),
        qnx8_fix="Use pthread_self() (thread ID within the process) together with getpid() to identify a thread.",
        source_pattern=r"(\bgettid\s*\(\s*\)|\bSYS_gettid\b|\b__NR_gettid\b)",
        diag_pattern=r"'?(SYS_gettid|__NR_gettid)'? undeclared",
        keywords=("gettid", "thread id", "tid", "pthread_self", "pidin"),
        example="pid_t tid = syscall(SYS_gettid);",
        diag_example="log.c:7:25: error: 'SYS_gettid' undeclared (first use in this function)",
    ),
    R(
        id="QNX8-SYSCALL-023",
        title="Raw syscall() / <sys/syscall.h> has no QNX equivalent",
        category="memory-libc",
        severity="error",
        explanation=(
            "QNX is a microkernel: most 'system calls' are messages to resource managers. There is no "
            "Linux syscall table or syscall() function."
        ),
        qnx8_fix="Call the POSIX/QNX library function directly (libc wraps kernel calls such as MsgSend, ThreadCtl, ClockTime).",
        source_pattern=r"(<sys/syscall\.h>|\bsyscall\s*\(\s*(SYS_|__NR_))",
        diag_pattern=r"sys/syscall\.h: No such file",
        keywords=("syscall", "sys/syscall.h", "__nr", "microkernel"),
        example="#include <sys/syscall.h>",
        diag_example="raw.c:1:10: fatal error: sys/syscall.h: No such file or directory",
    ),
    R(
        id="QNX8-SYSINFO-024",
        title="<sys/sysinfo.h> (sysinfo(), get_nprocs()) is glibc-specific",
        category="memory-libc",
        severity="error",
        explanation="sysinfo(), get_nprocs() and get_phys_pages() are not available on QNX.",
        qnx8_fix=(
            "CPU count: sysconf(_SC_NPROCESSORS_ONLN) (or _syspage_ptr->num_cpu via <sys/syspage.h>); "
            "memory: sysconf(_SC_PHYS_PAGES) * sysconf(_SC_PAGESIZE) where supported, or `pidin info` on target."
        ),
        source_pattern=r"(<sys/sysinfo\.h>|\bget_nprocs(_conf)?\s*\(|\bget_(av)?phys_pages\s*\()",
        diag_pattern=r"sys/sysinfo\.h",
        keywords=("sysinfo", "get_nprocs", "cpu count", "nprocessors", "syspage"),
        example="int n = get_nprocs();",
        diag_example="cpu.c:2:10: fatal error: sys/sysinfo.h: No such file or directory",
    ),
    R(
        id="QNX8-PROCFS-025",
        title="Parsing Linux /proc text files (/proc/cpuinfo, /proc/self/stat, ...)",
        category="ipc-system",
        severity="warning",
        explanation=(
            "QNX's /proc is provided by procnto and exposes per-process 'as' files queried with devctl() "
            "(DCMD_PROC_*), not Linux's text files such as /proc/meminfo or /proc/self/status."
        ),
        qnx8_fix=(
            "Use APIs instead: sysconf(), getrusage(), clock_gettime(CLOCK_PROCESS_CPUTIME_ID), or open "
            "/proc/<pid>/as and use devctl(DCMD_PROC_INFO, ...) from <sys/procfs.h>."
        ),
        source_pattern=r"\"/proc/(cpuinfo|meminfo|stat|loadavg|uptime|self/(stat|status|maps|exe|fd)|net/\w+|sys/)",
        match_strings=True,
        keywords=("/proc", "procfs", "cpuinfo", "meminfo", "self/exe", "devctl"),
        example='FILE *f = fopen("/proc/meminfo", "r");',
    ),
    R(
        id="QNX8-MMAP-026",
        title="Linux-only mmap features: mremap(), MAP_POPULATE, MAP_HUGETLB, madvise(MADV_DONTDUMP)",
        category="memory-libc",
        severity="warning",
        explanation=(
            "mremap() and these mmap()/madvise() flags are Linux extensions. Note that QNX normally backs "
            "private anonymous mappings eagerly; MAP_LAZY defers allocation."
        ),
        qnx8_fix="Drop MAP_POPULATE (default behaviour on QNX); replace mremap() with mmap-new + memcpy + munmap; guard huge-page code with #ifdef __linux__.",
        source_pattern=r"(\bmremap\s*\(|\bMAP_(POPULATE|HUGETLB|LOCKED|NORESERVE)\b|\bMADV_(DONTDUMP|HUGEPAGE|MERGEABLE)\b)",
        diag_pattern=r"'MAP_(POPULATE|HUGETLB)' undeclared",
        keywords=("mmap", "mremap", "map_populate", "hugepage", "madvise"),
        example="void *p = mmap(NULL, sz, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);",
        diag_example="pool.c:30:60: error: 'MAP_POPULATE' undeclared (first use in this function)",
    ),
    R(
        id="QNX8-SPLICE-027",
        title="splice()/tee()/vmsplice()/copy_file_range() are Linux-only zero-copy calls",
        category="ipc-system",
        severity="error",
        explanation="These kernel pipe-buffer operations do not exist on QNX.",
        qnx8_fix=(
            "Use a read()/write() loop with a reusable buffer; for bulk transfer between QNX processes "
            "use shared memory, or MsgSendv()/MsgReplyv() with iovecs to avoid intermediate copies."
        ),
        source_pattern=r"\b(splice|vmsplice|copy_file_range)\s*\(|\bSPLICE_F_\w+\b",
        keywords=("splice", "zero-copy", "tee", "vmsplice", "copy_file_range", "msgsendv"),
        example="splice(pipefd[0], NULL, sock, NULL, len, SPLICE_F_MOVE);",
    ),
    # ------------------------------------------------------------------ signals / timers
    R(
        id="QNX8-SIGEV-028",
        title="SIGEV_THREAD_ID is a Linux extension",
        category="signals-timers",
        severity="error",
        explanation="Linux can target a timer signal at a specific thread with SIGEV_THREAD_ID/_sigev_un._tid; QNX cannot.",
        qnx8_fix=(
            "Deliver timer events as pulses (SIGEV_PULSE_INIT) to a channel owned by the thread that "
            "should run, or use SIGEV_THREAD."
        ),
        source_pattern=r"\b(SIGEV_THREAD_ID|sigev_notify_thread_id|_sigev_un\._tid)\b",
        diag_pattern=r"'SIGEV_THREAD_ID' undeclared",
        keywords=("sigev_thread_id", "timer", "signal", "sigevent", "pulse"),
        example="sev.sigev_notify = SIGEV_THREAD_ID;",
        diag_example="t.c:12:25: error: 'SIGEV_THREAD_ID' undeclared (first use in this function)",
    ),
    R(
        id="QNX8-CLOCK-029",
        title="CLOCK_MONOTONIC_RAW / CLOCK_BOOTTIME / *_COARSE clocks are Linux-only",
        category="signals-timers",
        severity="warning",
        explanation=(
            "QNX supports CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_SOFTTIME and the CPU-time clocks; the Linux "
            "raw/boottime/coarse variants are not defined."
        ),
        qnx8_fix="Use CLOCK_MONOTONIC; for high-resolution cycle counts use ClockCycles() with SYSPAGE_ENTRY(qtime)->cycles_per_sec.",
        source_pattern=r"\bCLOCK_(MONOTONIC_RAW|MONOTONIC_COARSE|REALTIME_COARSE|BOOTTIME|TAI)(_ALARM)?\b",
        diag_pattern=r"'CLOCK_(MONOTONIC_RAW|BOOTTIME|MONOTONIC_COARSE)' undeclared",
        keywords=("clock_monotonic_raw", "clock_boottime", "clock", "time", "clockcycles"),
        example="clock_gettime(CLOCK_MONOTONIC_RAW, &ts);",
        diag_example="time.c:8:19: error: 'CLOCK_MONOTONIC_RAW' undeclared (first use in this function)",
    ),
    R(
        id="QNX8-PIMUTEX-030",
        title="Explicit PTHREAD_PRIO_NONE disables QNX's default priority inheritance",
        category="signals-timers",
        severity="info",
        explanation=(
            "QNX mutexes use priority inheritance by default, which bounds priority inversion between "
            "real-time threads. Code ported from Linux sometimes sets PTHREAD_PRIO_NONE explicitly."
        ),
        qnx8_fix=(
            "Keep the QNX default (PTHREAD_PRIO_INHERIT) for mutexes shared between priority levels; "
            "use `qnx_capture_trace` to see which threads block in the MUTEX state."
        ),
        source_pattern=r"\bPTHREAD_PRIO_NONE\b",
        keywords=(
            "priority inheritance",
            "mutex",
            "prio_inherit",
            "priority inversion",
            "pthread_mutexattr_setprotocol",
        ),
        example="pthread_mutexattr_setprotocol(&ma, PTHREAD_PRIO_NONE);",
    ),
    # ------------------------------------------------------------------ build system
    R(
        id="QNX8-QNXSOURCE-031",
        title="_GNU_SOURCE does not unlock QNX extensions; strict -std=c99/c11 hides them",
        category="build-system",
        severity="info",
        explanation=(
            "QNX headers expose QNX-specific APIs (ThreadCtl, pthread_setname_np, ...) under _QNX_SOURCE. "
            "Projects that build with -std=c11/-std=c++17 (strict ANSI) or only define _GNU_SOURCE can "
            "get implicit-declaration errors for QNX and POSIX extensions."
        ),
        qnx8_fix="Add -D_QNX_SOURCE to CFLAGS/CXXFLAGS (CMake: add_compile_definitions(_QNX_SOURCE)), or use -std=gnu11/gnu++17.",
        source_pattern=r"^\s*#\s*define\s+_GNU_SOURCE\b",
        diag_pattern=r"implicit declaration of function '?(ThreadCtl|pthread_setname_np|ChannelCreate|MsgSendPulse)",
        keywords=("_qnx_source", "_gnu_source", "feature test macro", "-std", "implicit declaration"),
        example="#define _GNU_SOURCE",
        diag_example="main.c:20:5: warning: implicit declaration of function 'pthread_setname_np'",
        fix_snippet="CFLAGS += -D_QNX_SOURCE",
    ),
    R(
        id="QNX8-LIBS-032",
        title="-lrt / -ldl / -lutil (and sometimes -lpthread) are glibc-split libraries",
        category="build-system",
        severity="warning",
        explanation=(
            "glibc historically split POSIX realtime, dlopen and pthread functions into librt/libdl/libpthread. "
            "On QNX these functions are provided by libc, so the Linux flags are unnecessary and the linker "
            "fails with 'cannot find -lrt' when the SDP ships no such library."
        ),
        qnx8_fix=(
            'Remove the flags on QNX (CMake: if(NOT CMAKE_SYSTEM_NAME STREQUAL "QNX") ... endif(); '
            "prefer find_package(Threads) and ${CMAKE_DL_LIBS}, which are empty when not needed)."
        ),
        source_pattern=r"(?<![\w-])-l(rt|dl|util)\b",
        diag_pattern=r"cannot find -l(rt|dl|util|pthread)\b",
        applies_to=("build",),
        keywords=("-lrt", "-ldl", "-lpthread", "-lutil", "cannot find", "linker", "libc"),
        example="LDLIBS += -lpthread -lrt",
        diag_example="ld: cannot find -lrt: No such file or directory",
    ),
    R(
        id="QNX8-CMAKE-033",
        title='CMake logic keyed on Linux (if(LINUX), CMAKE_SYSTEM_NAME STREQUAL "Linux")',
        category="build-system",
        severity="warning",
        explanation=(
            'With a QNX toolchain file CMAKE_SYSTEM_NAME is "QNX" (and the QNXNTO variable is set), so '
            "Linux-only branches are skipped and generic UNIX branches may pull in Linux assumptions."
        ),
        qnx8_fix=(
            'Add explicit QNX branches: if(CMAKE_SYSTEM_NAME STREQUAL "QNX") target_link_libraries(... socket) '
            "and add_compile_definitions(_QNX_SOURCE). Configure with "
            "-DCMAKE_TOOLCHAIN_FILE=qnx800-x86_64.cmake (see qnx_generate_cmake_toolchain)."
        ),
        source_pattern=r"(\bif\s*\(\s*(NOT\s+)?LINUX\b|CMAKE_SYSTEM_NAME\s+(STREQUAL|MATCHES)\s+\"?Linux\"?|\bUNIX\s+AND\s+NOT\s+APPLE\b)",
        applies_to=("build",),
        keywords=("cmake", "toolchain", "cmake_system_name", "qnxnto", "cross-compile"),
        example='if(CMAKE_SYSTEM_NAME STREQUAL "Linux")',
    ),
    R(
        id="QNX8-AUTOTOOLS-034",
        title="Autotools: host triplet and config.sub must know x86_64-pc-nto-qnx8.0.0",
        category="build-system",
        severity="warning",
        explanation=(
            "Cross-compiling an Autotools project needs --host=x86_64-pc-nto-qnx8.0.0 (or "
            "aarch64-unknown-nto-qnx8.0.0); old config.sub/config.guess files reject the 'nto-qnx' OS "
            "and AC_RUN_IFELSE checks cannot run on the host."
        ),
        qnx8_fix=(
            "Refresh config.sub/config.guess (autoreconf -fi), then run "
            './configure --host=x86_64-pc-nto-qnx8.0.0 CC="qcc -Vgcc_ntox86_64" CFLAGS="-D_QNX_SOURCE" '
            'LIBS="-lsocket"; pre-seed cache variables (ac_cv_*) for run-time tests.'
        ),
        source_pattern=r"(\bAC_RUN_IFELSE\b|\bAC_CANONICAL_HOST\b|\*-\*-linux\*\)|\bhost_os\b.*linux)",
        diag_pattern=r"(Invalid configuration [`']?\w+-\w+-nto|machine [`']?\S+' not recognized|cannot run test program while cross compiling)",
        applies_to=("build",),
        keywords=("autotools", "configure", "config.sub", "--host", "triplet", "autoconf", "cross compiling"),
        example="AC_CANONICAL_HOST",
        diag_example="configure: error: cannot run test program while cross compiling",
    ),
    R(
        id="QNX8-LINUXGUARD-035",
        title="#ifdef __linux__ branches with no QNX alternative",
        category="build-system",
        severity="info",
        explanation=(
            "QNX defines __QNX__ and __QNXNTO__, not __linux__. Code that only special-cases __linux__ "
            "falls through to a generic (often unsupported) branch on QNX."
        ),
        qnx8_fix="Add an explicit `#elif defined(__QNX__)` branch next to each `#ifdef __linux__`.",
        source_pattern=r"^\s*#\s*(if|ifdef|elif)\b.*\b__linux(__)?\b",
        keywords=("__linux__", "__qnx__", "__qnxnto__", "ifdef", "preprocessor", "platform guard"),
        example="#ifdef __linux__",
    ),
    R(
        id="QNX8-SYSLOG-036",
        title="syslog() works on QNX 8.0, but slog2 is the native system log",
        category="build-system",
        severity="info",
        explanation=(
            "QNX OS 8.0's libc provides openlog()/syslog(), so Linux logging code compiles and runs unchanged; on "
            "the reference QNX 8.0 image its lines reach slogger2 with a syslog-style text prefix. QNX's native "
            "facility is slog2: per-process buffer sets, real severities (slog2info -S, qnx_read_slog2 "
            "min_severity), verbosity control and no text formatting on the hot path."
        ),
        qnx8_fix=(
            "Keep syslog() if portability matters. For QNX-native logs, register a buffer set once with "
            "slog2_register() and log with slog2f()/slog2c(); link -lslog2 (QNX8-SLOG2-008). Map LOG_ERR -> "
            "SLOG2_ERROR, LOG_WARNING -> SLOG2_WARNING, LOG_INFO -> SLOG2_INFO, LOG_DEBUG -> SLOG2_DEBUG1."
        ),
        source_pattern=r"^\s*#\s*include\s*<syslog\.h>",
        keywords=("syslog", "openlog", "vsyslog", "logging", "slog2", "slog2f", "slog2_register", "slogger2"),
        example="#include <syslog.h>",
        fix_snippet=(
            "#include <sys/slog2.h>\n"
            "static slog2_buffer_t g_log;\n"
            'slog2_buffer_set_config_t cfg = {.num_buffers = 1, .buffer_set_name = "myapp",\n'
            '    .verbosity_level = SLOG2_INFO, .buffer_config = {{.buffer_name = "main", .num_pages = 4}}};\n'
            'if (slog2_register(&cfg, &g_log, 0) == -1) perror("slog2_register");\n'
            'slog2f(g_log, 0, SLOG2_INFO, "started pid=%d", getpid());  /* link with -lslog2 */'
        ),
    ),
]

_RULES_BY_ID: dict[str, PortingRule] = {r.id: r for r in PORTING_RULES}

_STOPWORDS = {
    "the",
    "and",
    "for",
    "with",
    "how",
    "what",
    "use",
    "using",
    "qnx",
    "linux",
    "to",
    "on",
    "in",
    "of",
    "a",
    "an",
    "is",
    "do",
    "i",
    "my",
    "replace",
    "instead",
    "port",
    "porting",
    "8.0",
    "qnx8",
}


def get_rule(rule_id: str) -> PortingRule | None:
    return _RULES_BY_ID.get(rule_id.upper())


def lookup_rules(query: str, limit: int = 10, category: str | None = None) -> list[dict]:
    """Rank rules by relevance to a free-text query, an API name, a header, or a rule ID."""
    q = query.strip()
    if not q:
        return []
    ql = q.lower()
    terms = [t for t in re.split(r"[\s,;]+", ql) if len(t) >= 3 and t not in _STOPWORDS]
    scored = []
    for rule in PORTING_RULES:
        if category and rule.category != category:
            continue
        hay = " ".join(
            [rule.id, rule.title, rule.category, rule.explanation, rule.qnx8_fix, " ".join(rule.keywords)]
        ).lower()
        score = 0
        if ql == rule.id.lower():
            score += 100
        if ql in hay:
            score += 10
        if any(ql == k.lower() for k in rule.keywords):
            score += 8
        for pat in (rule.source_pattern, rule.diag_pattern):
            if pat and re.search(pat, q, re.IGNORECASE | re.MULTILINE):
                score += 6
        for t in terms:
            if t in hay:
                score += 2 if any(t in k.lower() for k in rule.keywords) else 1
        if score > 0:
            scored.append((score, rule))
    scored.sort(key=lambda x: (-x[0], x[1].id))
    return [dict(r.to_dict(), score=s) for s, r in scored[:limit]]


def match_diagnostics(compiler_output: str) -> list[dict]:
    """Return rules whose diagnostic (or source) pattern appears in qcc/ld output."""
    hits: list[dict] = []
    for rule in PORTING_RULES:
        pat = rule.diag_pattern or rule.source_pattern
        if pat and re.search(pat, compiler_output, re.IGNORECASE | re.MULTILINE):
            hits.append(rule.to_dict())
    return hits


# ---------------------------------------------------------------------- static auditor

SOURCE_EXTS = {".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp", ".hxx", ".inl"}
BUILD_EXTS = {".cmake", ".mk", ".am", ".ac", ".in", ".pro", ".bp", ".build", ".sh"}
BUILD_NAMES = {
    "Makefile",
    "makefile",
    "GNUmakefile",
    "CMakeLists.txt",
    "configure.ac",
    "configure.in",
    "meson.build",
    "Makefile.am",
    "Makefile.in",
}
SKIP_DIRS = {".git", ".hg", ".svn", "build", "_build", "node_modules", ".venv", "venv", "__pycache__", "CMakeFiles"}

_SOCKET_USE_RE = re.compile(
    r"\b(socket|bind|listen|accept|connect|getaddrinfo|recvfrom|sendto|setsockopt|inet_pton|gethostbyname)\s*\("
)
_SLOG2_USE_RE = re.compile(r"\bslog2(_register|f|c|_set_default_buffer)\s*\(")
_BACKTRACE_USE_RE = re.compile(r"\bbt_get_backtrace\s*\(")


def strip_c_comments(text: str, blank_strings: bool = False) -> str:
    """Remove // and /* */ comments while preserving line numbers.

    With ``blank_strings=True`` the *contents* of string/char literals are replaced
    by spaces too, so ``perror("epoll_create1")`` does not look like an epoll call.
    """
    out: list[str] = []
    i, n = 0, len(text)
    state = "code"  # code | line | block | str | chr
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == "code":
            if c == "/" and nxt == "/":
                state, i = "line", i + 2
                continue
            if c == "/" and nxt == "*":
                state, i = "block", i + 2
                out.append("  ")
                continue
            if c == '"':
                state = "str"
            elif c == "'":
                state = "chr"
            out.append(c)
        elif state == "line":
            if c == "\n":
                state = "code"
                out.append(c)
        elif state == "block":
            if c == "*" and nxt == "/":
                state, i = "code", i + 2
                out.append("  ")
                continue
            out.append("\n" if c == "\n" else " ")
        else:  # inside a string or char literal
            closing = (state == "str" and c == '"') or (state == "chr" and c == "'") or c == "\n"
            out.append(c if (closing or not blank_strings) else " ")
            if c == "\\" and nxt and nxt != "\n":
                out.append(" " if blank_strings else nxt)
                i += 2
                continue
            if closing:
                state = "code"
        i += 1
    return "".join(out)


def strip_hash_comments(text: str) -> str:
    """Strip '#' comments from Makefile/CMake/shell-style build files (line numbers preserved)."""
    return "\n".join(re.sub(r"(^|\s)#.*$", r"\1", ln) for ln in text.split("\n"))


def _file_kind(path: Path) -> str | None:
    if path.name in BUILD_NAMES or path.suffix.lower() in BUILD_EXTS:
        return "build"
    if path.suffix.lower() in SOURCE_EXTS:
        return "source"
    return None


def _is_skipped_dir(part: str) -> bool:
    return part in SKIP_DIRS or part.startswith(("build-", "cmake-build-", "_build-"))


def _iter_project_files(repo_dir: Path) -> Iterable[tuple[Path, str]]:
    cmake_build_dirs = {p.parent for p in repo_dir.rglob("CMakeCache.txt") if p.parent != repo_dir}
    for path in sorted(repo_dir.rglob("*")):
        rel_dirs = path.relative_to(repo_dir).parts[:-1]
        if any(_is_skipped_dir(part) for part in rel_dirs):
            continue
        if cmake_build_dirs and any(parent in cmake_build_dirs for parent in path.parents):
            continue
        if not path.is_file():
            continue
        kind = _file_kind(path)
        if kind:
            yield path, kind


#: Macros that are defined only on a non-QNX OS: a branch requiring one of them is never compiled on QNX.
_NON_QNX_OS_MACROS = {
    "__linux__",
    "__linux",
    "linux",
    "__gnu_linux__",
    "__ANDROID__",
    "__APPLE__",
    "_WIN32",
    "__FreeBSD__",
}
_QNX_MACROS = {"__QNX__", "__QNXNTO__"}
_PP_DIRECTIVE_RE = re.compile(r"^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b(.*)$")
_PP_TEST_RE = re.compile(r"^(!?)\s*(?:defined\s*\(\s*(\w+)\s*\)|defined\s+(\w+)|(\w+))$")

_EXCLUDED, _TAKEN = "excluded-on-qnx", "taken-on-qnx"


def _strip_parens(expr: str) -> str:
    while expr.startswith("(") and expr.endswith(")") and expr.count("(") == 1 and expr.count(")") == 1:
        expr = expr[1:-1].strip()
    return expr


def _classify_test(expr: str) -> str | None:
    """One test such as ``defined(__linux__)`` or ``!defined(__QNX__)``: excluded on QNX, taken on QNX, or unknown."""
    m = _PP_TEST_RE.match(_strip_parens(expr.strip()))
    if not m:
        return None
    negated, name = bool(m.group(1)), m.group(2) or m.group(3) or m.group(4)
    if name in _NON_QNX_OS_MACROS:
        return _TAKEN if negated else _EXCLUDED
    if name in _QNX_MACROS:
        return _EXCLUDED if negated else _TAKEN
    return None


def _classify_condition(expr: str) -> str | None:
    """Classify a ``#if``/``#elif`` expression. Undecidable conditions return None (the branch is audited normally)."""
    expr = _strip_parens(expr.strip())
    if "&&" in expr and "||" not in expr:
        parts = [_classify_test(p) for p in expr.split("&&")]
        if _EXCLUDED in parts:  # one false conjunct on QNX makes the whole branch dead on QNX
            return _EXCLUDED
        return _TAKEN if all(p == _TAKEN for p in parts) else None
    if "||" in expr and "&&" not in expr:
        parts = [_classify_test(p) for p in expr.split("||")]
        if _TAKEN in parts:
            return _TAKEN
        return _EXCLUDED if all(p == _EXCLUDED for p in parts) else None
    return _classify_test(expr)


def non_qnx_branch_lines(lines: list[str]) -> list[bool]:
    """For each line, whether it sits in a preprocessor branch that QNX never compiles, such as the body of
    ``#ifdef __linux__``, the ``#else`` of ``#ifndef __linux__`` or of ``#ifdef __QNX__``, nested to any depth.
    Directive lines themselves are reported as outside the branch they open or close."""
    stack: list[dict] = []  # per #if chain: is the current branch excluded, and was an earlier branch taken on QNX
    out: list[bool] = []
    for line in lines:
        m = _PP_DIRECTIVE_RE.match(line)
        if not m:
            out.append(any(f["excluded"] for f in stack))
            continue
        out.append(any(f["excluded"] for f in stack))
        kind, rest = m.group(1), m.group(2).split("//")[0].strip().rstrip("\\").strip()
        if kind in ("if", "ifdef", "ifndef"):
            if kind == "ifdef":
                cls = _classify_test(rest)
            elif kind == "ifndef":
                cls = _classify_test("!" + rest)
            else:
                cls = _classify_condition(rest)
            stack.append({"excluded": cls == _EXCLUDED, "taken": cls == _TAKEN})
        elif not stack:
            continue  # unbalanced #elif/#else/#endif: ignore rather than guess
        elif kind == "elif":
            frame = stack[-1]
            if frame["taken"]:
                frame["excluded"] = True
            else:
                cls = _classify_condition(rest)
                frame["excluded"] = cls == _EXCLUDED
                frame["taken"] = cls == _TAKEN
        elif kind == "else":
            frame = stack[-1]
            frame["excluded"] = frame["taken"]
        else:  # endif
            stack.pop()
    return out


def qnx_guarded_chain_lines(lines: list[str]) -> set[int]:
    """0-based indices of the ``#if``/``#ifdef``/``#ifndef``/``#elif`` lines of every preprocessor chain that already
    has a branch QNX compiles explicitly (``#elif defined(__QNX__)``, ``#ifdef __QNXNTO__``, ...)."""
    stack: list[dict] = []
    out: set[int] = set()
    for i, line in enumerate(lines):
        m = _PP_DIRECTIVE_RE.match(line)
        if not m:
            continue
        kind, rest = m.group(1), m.group(2).split("//")[0].strip().rstrip("\\").strip()
        if kind in ("if", "ifdef", "ifndef"):
            if kind == "ifdef":
                cls = _classify_test(rest)
            elif kind == "ifndef":
                cls = _classify_test("!" + rest)
            else:
                cls = _classify_condition(rest)
            stack.append({"lines": [i], "qnx": cls == _TAKEN})
        elif not stack:
            continue
        elif kind == "elif":
            stack[-1]["lines"].append(i)
            stack[-1]["qnx"] |= _classify_condition(rest) == _TAKEN
        elif kind == "endif":
            chain = stack.pop()
            if chain["qnx"]:
                out.update(chain["lines"])
    return out


#: Rules about a whole #if chain, silenced when that chain already has an explicit QNX branch.
_CHAIN_RULES = {"QNX8-LINUXGUARD-035"}


def _finding(rule: PortingRule, file: str, line: int, snippet: str) -> dict:
    return {
        "file": file,
        "line": line,
        "snippet": snippet.strip()[:200],
        "rule_id": rule.id,
        "severity": rule.severity,
        "category": rule.category,
        "title": rule.title,
        "qnx8_fix": rule.qnx8_fix,
    }


def audit_directory(repo_dir: Path) -> list[dict]:
    """Scan a C/C++ project for Linux-only APIs and QNX 7 -> 8 pitfalls.

    Returns findings with ``file:line`` citations.  Besides per-line pattern
    matches, two project-level link checks are performed: socket API use without
    ``-lsocket`` and slog2 use without ``-lslog2`` in any build file.

    Code in a branch QNX never compiles (``#ifdef __linux__``, the ``#else`` of
    ``#ifdef __QNX__``, ...) is still reported, but as ``info`` with
    ``not_compiled_on_qnx: true`` and its ``original_severity``, and it does not
    count as socket/slog2 use for the link checks. ``QNX8-LINUXGUARD-035`` is not
    reported for an ``#if`` chain that already has an explicit QNX branch.
    """
    repo_dir = Path(repo_dir)
    findings: list[dict] = []
    build_texts: dict[str, str] = {}
    socket_use: tuple[str, int, str] | None = None
    slog2_use: tuple[str, int, str] | None = None

    for path, kind in _iter_project_files(repo_dir):
        try:
            raw = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = str(path.relative_to(repo_dir))
        if kind == "source":
            text = strip_c_comments(raw)
            code_only = strip_c_comments(raw, blank_strings=True).splitlines()
        else:
            text = strip_hash_comments(raw)
            build_texts[rel] = text
            code_only = text.splitlines()
        raw_lines = raw.splitlines()
        text_lines = text.splitlines()
        not_on_qnx = non_qnx_branch_lines(text_lines) if kind == "source" else [False] * len(text_lines)
        qnx_chains = qnx_guarded_chain_lines(text_lines) if kind == "source" else set()
        for lineno, line in enumerate(text_lines, start=1):
            if not line.strip():
                continue
            shown = raw_lines[lineno - 1] if lineno - 1 < len(raw_lines) else line
            code_line = code_only[lineno - 1] if lineno - 1 < len(code_only) else line
            for rule in PORTING_RULES:
                if not rule.source_pattern or kind not in rule.applies_to:
                    continue
                if re.search(rule.source_pattern, line if rule.match_strings else code_line):
                    if rule.id in _CHAIN_RULES and lineno - 1 in qnx_chains:
                        continue  # this #ifdef __linux__ already has an #elif defined(__QNX__) branch
                    f = _finding(rule, rel, lineno, shown)
                    if not_on_qnx[lineno - 1]:
                        # e.g. the Linux path a port keeps under #ifdef __linux__: QNX never compiles it.
                        f["original_severity"], f["severity"] = f["severity"], "info"
                        f["not_compiled_on_qnx"] = True
                    findings.append(f)
            if kind == "source" and not not_on_qnx[lineno - 1]:
                if socket_use is None and _SOCKET_USE_RE.search(code_line):
                    socket_use = (rel, lineno, shown)
                if slog2_use is None and _SLOG2_USE_RE.search(code_line):
                    slog2_use = (rel, lineno, shown)

    def _links(lib: str) -> bool:
        pat = re.compile(rf"(-l{lib}\b|target_link_libraries\s*\([^)]*\b{lib}\b)")
        return any(pat.search(t) for t in build_texts.values())

    # Cite the top-most build file, at the line that performs the link step.
    build_file = min(build_texts, key=lambda k: (k.count("/"), k), default="(no build file found)")
    link_line, link_text = 1, ""
    for i, ln in enumerate(build_texts.get(build_file, "").splitlines(), start=1):
        if re.search(r"\$\((CC|CXX|LINK\.\w+)\)|\bLDLIBS\b|\bLDFLAGS\b|target_link_libraries|add_executable", ln):
            link_line, link_text = i, ln
            break
    for use, lib, rule_id in ((socket_use, "socket", "QNX8-SOCK-001"), (slog2_use, "slog2", "QNX8-SLOG2-008")):
        if use and not _links(lib):
            rule = _RULES_BY_ID[rule_id]
            f = _finding(rule, build_file, link_line, link_text or f"no -l{lib} in any build file")
            f["message"] = f"sources call {lib} APIs but no build file links -l{lib}"
            f["evidence"] = {"file": use[0], "line": use[1], "snippet": use[2].strip()[:200]}
            findings.append(f)
    return findings


def summarize_findings(findings: list[dict]) -> dict:
    by_sev: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_rule[f["rule_id"]] = by_rule.get(f["rule_id"], 0) + 1
    return {"by_severity": by_sev, "by_rule": dict(sorted(by_rule.items()))}


def porting_guide_markdown() -> str:
    """Render the full knowledge base as a Markdown porting guide."""
    parts = [
        "# QNX OS 8.0 Linux-to-QNX Porting Guide",
        "",
        "Generated from the qnx-mcp knowledge base "
        f"({len(PORTING_RULES)} rules). Target: QNX SDP 8.0, `qcc -Vgcc_ntox86_64` / `-Vgcc_ntoaarch64le`.",
        "",
    ]
    for cat in CATEGORIES:
        rules = [r for r in PORTING_RULES if r.category == cat]
        if not rules:
            continue
        parts.append(f"## {cat}")
        parts.append("")
        for r in rules:
            parts.append(f"### {r.id}: {r.title}")
            parts.append(f"- **Severity:** {r.severity}")
            parts.append(f"- **Why:** {r.explanation}")
            parts.append(f"- **QNX 8.0 fix:** {r.qnx8_fix}")
            if r.example:
                parts.append(f"- **Linux code that triggers it:** `{r.example}`")
            if r.fix_snippet:
                parts.append("- **Replacement:**")
                parts.append("")
                parts.append("```c")
                parts.append(r.fix_snippet)
                parts.append("```")
            parts.append("")
    return "\n".join(parts)
