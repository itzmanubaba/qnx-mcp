# Codelab: Connect Any AI Coding Agent to QNX OS 8.0 on Linux + QEMU via MCP

> **Track:** Best Codelab / Tutorial · **Time:** ~35 minutes · **Target:** QNX OS 8.0, QEMU `x86_64`, on a Linux host
> **You will need:** Linux x86_64 host (host-side steps verified on Ubuntu 24.04.5 LTS), Python ≥ 3.10, a free myQNX account with a QNX SDP 8.0 (non-commercial) license, and ~10 GB of disk.

## What you will build

By the end you will have an AI coding agent (Claude Code, Cursor, or VS Code Copilot) that can **audit, cross-compile, deploy, run, and inspect** C code on a live QNX OS 8.0 virtual machine, all through 10 MCP tools:

```
 ┌──────────────────────┐  MCP / stdio   ┌───────────────────────────────┐   SSH / SCP   ┌──────────────────────────┐
 │ Claude Code / Cursor │ ─────────────► │ qnx-mcp (Python, this repo)   │ ────────────► │ QNX OS 8.0 in QEMU       │
 │ VS Code (any client) │ ◄───────────── │  porting KB (36 rules)        │ ◄──────────── │  pidin · slog2info       │
 └──────────────────────┘   JSON results │  static auditor · ELF check   │  structured   │  tracelogger · io-sock   │
                                         │  qnxsdp-env.sh → qcc/q++/make │  output       │  /data/qnx-mcp (workdir) │
                                         │  traceprinter (host)          │               └──────────────────────────┘
                                         └───────────────────────────────┘
```

You will learn:

1. How to boot QNX OS 8.0 headless in QEMU with working SSH.
2. How to register an MCP server with three popular agents.
3. How the QNX 8.0 porting loop works: `epoll` → `poll()`, `sched_setaffinity` → `ThreadCtl(_NTO_TCTL_RUNMASK)`, `-lsocket` for io-sock, `slog2` logging.
4. How to read live scheduler state (`pidin`) and kernel-trace *structure* (`tracelogger`) as JSON.

### How to read this codelab

| Marker | Meaning |
|---|---|
| ✅ **Verified** | Command and output were run and captured on the authoring host (Linux, no QNX needed). Output is pasted verbatim. |
| 🧪 **Live** | Needs QNX SDP 8.0 + the QEMU VM. Responses are **real excerpts** from the reference run on 2026-12-02 (SDP 8.0 + patch set 8.0.6, x86_64 QEMU/TCG), taken from `docs/captures/verify_live_mcp.json` and `docs/captures/demo_port_loop.json`. Long fields are trimmed (`…`). PIDs, ports and timestamps will differ on your VM. `scripts/verify_live_mcp.py` captures *your* responses to `docs/captures/`. |

> **License note.** QNX's non-commercial license does not allow publishing comparative OS performance benchmarks. Nothing in this codelab, and nothing `qnx-mcp` returns, is a benchmark: the trace tool reports *structure* only (thread states, IPC counts, contention advisories).

---

## Step 1 — QNX SDP 8.0 and a headless QNX 8.0 VM (≈10 min)

### 1.1 Host packages

```bash
sudo apt-get update
sudo apt-get install -y qemu-system-x86 openssh-client python3-venv make git
ls -l /dev/kvm   # KVM is optional; without it QEMU uses TCG emulation
```

### 1.2 Install QNX SDP 8.0 (headless) ✅

1. Create a free **myQNX** account and get a *QNX SDP 8.0 non-commercial* license (QNX Everywhere).
2. Download the QNX Software Center installer for Linux (`qnx-setup-<ver>-linux.run`) and install it. On a server
   without a display, the GUI it tries to launch at the end fails with `Cannot open display`. That's harmless:
   everything below uses the command-line tool `qnxsoftwarecenter_clt`.

```bash
chmod +x qnx-setup-*-linux.run && ./qnx-setup-*-linux.run --nox11     # accept the license; default path ~/qnx
QSC=~/qnx/qnxsoftwarecenter/qnxsoftwarecenter_clt
read -rp "myQNX user: " U; read -rsp "myQNX password: " P; echo         # keeps the password out of shell history
"$QSC" -myqnx.user "$U" -myqnx.password "$P" -syncLicenseKeys          # pull your license key from myQNX
"$QSC" -myqnx.user "$U" -myqnx.password "$P" -activateAll              # "Disabled" -> "Activated"
"$QSC" -myqnx.user "$U" -myqnx.password "$P" -mirror                   # fetch package metadata (see note)
"$QSC" -myqnx.user "$U" -myqnx.password "$P" -installBaseline com.qnx.qnx800 -destination ~/qnx800 -cleanInstall
"$QSC" -myqnx.user "$U" -myqnx.password "$P" -destination ~/qnx800 -installPackage com.qnx.qnx800.patchset806
```

Notes from doing this on a real server:

- `Error: Cannot read the array length because "allrepos" is null` on `-listAccessible` or `-installBaseline`
  means the package metadata was never downloaded. Run `-mirror` once.
- `-listLicenseKeys` showing your key as `Disabled` means it is registered but not activated. Run `-activateAll` **as its own command**.
- The SDP 8.0 baseline ID is `com.qnx.qnx800` (not `com.qnx.sdp/8.0`). Patch sets are separate packages
  (`com.qnx.qnx800.patchset80N`). `-listUpdates` doesn't show them, so check with
  `-listAccessible | grep patchset`. The base install is the 2023 GA release, so install the latest patch set.
- QSC logs its full command line, **including `-myqnx.password`**, to `~/.qnx/swupdate/.metadata/.log`.
  Delete or scrub that file afterwards.

Check the install:

```bash
source ~/qnx800/qnxsdp-env.sh
qcc -V 2>&1 | grep gcc_ntox86_64        # 12.2.0,gcc_ntox86_64 (default), plus _cxx (libc++) and _gpp variants
which mkqnximage traceprinter
```

`qnx-mcp` looks for `qnxsdp-env.sh` in `$QNX_SDP_DIR`, then (if you already sourced the env) under `$QNX_HOST/../../..`, then `~/qnx800`, `~/qnx/qnx800`, `/opt/qnx800`. Set `QNX_SDP_DIR` if your SDP lives somewhere else.

### 1.3 Build and boot the VM ✅

**Already have a QNX 8.0 VM** (for example, one shared with another project)? Reuse it and skip to 1.4. `qnx-mcp` only writes inside its own `/data/qnx-mcp` directory, and the config rejects `/data/aegis` or any bare `/data` workdir.

Otherwise:

```bash
git clone https://github.com/manvendersingh21/qnx-mcp.git && cd qnx-mcp
./scripts/bootstrap_qnx_qemu.sh                       # ~/qnxvm-mcp, SSH on 127.0.0.1:2222 (QNX_SSH_PORT to change)
tmux new -d -s qnxvm ~/qnxvm-mcp/run_headless.sh      # boot; `tmux attach -t qnxvm` for the serial console
```

The first boot takes about a minute without KVM. There are no guest-console steps: SSH comes up by itself.

What the bootstrap script does (read it, it's short):

| Step | Action |
|---|---|
| 0 | Refuses to build a second VM if the SSH port already answers, and refuses unsafe `QNX_VM_DIR`s |
| 1 | Sources `qnxsdp-env.sh` and checks for `qcc`, `mkqnximage`, `qemu-system-x86_64` |
| 2 | Creates a **dedicated** key `~/.ssh/qnxvm_ed25519`, so only that public key is baked into the image |
| 3 | `mkqnximage --type=qemu --arch=x86_64 --ssh-ident=... --sshd-pregen=yes --python=yes`, plus two snippets that work around an sshd crash (below) |
| 4 | Writes `run_headless.sh`: the same disk/boot arguments as mkqnximage's runner (`-kernel output/ifs.bin`, IDE disk), but **user-mode networking** with `hostfwd` for SSH and the UDP ports, instead of mkqnximage's host bridge (which would create `br0`, start dnsmasq and make `qemu-bridge-helper` setuid root on your server) |

**The sshd workaround.** On SDP 8.0 + patch set 8.0.6, the image's stock `sshd` (OpenSSH 10.4) segfaults at
boot (`---> Starting sshd` / `Memory fault (core dumped)`). Bisecting with `sshd -t -f <config>` on the guest
showed it crashes on any RSA `HostKey`, and on more than one `HostKey` line. The stock config has both. A
`.custom` snippet can't replace the stock config (the first definition in the buildfile wins), so the script
ships `/system/etc/ssh/sshd_config.qnxmcp` (ed25519 only) and starts sshd from `post_startup.sh` with `-D … &`.
If sshd is left to daemonize itself from the boot script, the listener dies on its first connection
(`recv_rexec_state: ssh_msg_recv failed` in `/tmp/sshd.log`). The stock line still prints its
`Memory fault` during boot. That's expected and harmless.

### 1.4 Check SSH from the host ✅

```bash
ssh -i ~/.ssh/qnxvm_ed25519 -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@127.0.0.1 uname -a
# QNX qnxmcp 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64
```

The release field must read `8.0.x`: `qnx_env_check` and `qnx_qemu_status` both test `sysname == "QNX"` and `release.startswith("8.")`.

---

## Step 2 — Install and register `qnx-mcp` (≈5 min)

### 2.1 Install and run the unit suite ✅

```bash
cd qnx-mcp
python3 -m venv .venv            # or: uv venv --seed .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -q
.venv/bin/qnx-mcp --help         # direct CLI subcommands (bare `qnx-mcp` runs the MCP stdio server)
```

Verified output on the authoring host (no QNX needed: SSH and the SDP are mocked):

```
all tests pass (0 failed)
```

Five of these run the parsers against **real** QNX 8.0 output shipped in `tests/fixtures/live/` (captured on the reference VM). Step 3.3's `--save-fixtures` replaces those files with captures from *your* VM.

### 2.2 Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `QNX_SDP_DIR` | auto-discovered | Directory containing `qnxsdp-env.sh` |
| `QNX_SSH_PORT` / `QNX_TARGET_PORT` | `2222` | Host port forwarded to the guest's sshd |
| `QNX_TARGET_HOST` / `QNX_TARGET_USER` | `127.0.0.1` / `root` | SSH endpoint |
| `QNX_SSH_KEY` | `~/.ssh/qnxvm_ed25519` if it exists, else `~/.ssh/id_ed25519` | Private key (BatchMode, so no password prompts). The default is the key the bootstrap creates, so a bootstrapped VM needs no override; an explicit value is used exactly as given |
| `QNX_REMOTE_WORKDIR` | `/data/qnx-mcp` | The only directory `qnx-mcp` writes to on the target |
| `QNX_ARCH` | `x86_64` | `x86_64` or `aarch64le` (used by the ELF check and `qnx_compile`) |
| `QNX_MCP_LOG_LEVEL` | `WARNING` | Server log level (logs go to **stderr** only) |

### 2.3 Register with your agent

Replace `/home/you/qnx-mcp` with your absolute checkout path.

**Claude Code**: create a project-scoped `.mcp.json` at your repo root:

```json
{
  "mcpServers": {
    "qnx-mcp": {
      "command": "/home/you/qnx-mcp/.venv/bin/qnx-mcp",
      "args": [],
      "env": {
        "QNX_SDP_DIR": "/home/you/qnx800",
        "QNX_REMOTE_WORKDIR": "/data/qnx-mcp"
      }
    }
  }
}
```

…or register it from the CLI:

```bash
claude mcp add qnx-mcp -s project \
  -e QNX_SDP_DIR=$HOME/qnx800 \
  -- $HOME/qnx-mcp/.venv/bin/qnx-mcp
claude mcp get qnx-mcp  # this server's status only (`claude mcp list` also prints your other servers)
```

**Cursor**: `.cursor/mcp.json` in the project (or `~/.cursor/mcp.json` globally):

```json
{
  "mcpServers": {
    "qnx-mcp": {
      "command": "/home/you/qnx-mcp/.venv/bin/qnx-mcp",
      "env": { "QNX_SDP_DIR": "/home/you/qnx800" }
    }
  }
}
```

**VS Code (Copilot agent mode)**: `.vscode/mcp.json`. Note that the top-level key is `servers`, not `mcpServers`:

```json
{
  "servers": {
    "qnx-mcp": {
      "type": "stdio",
      "command": "/home/you/qnx-mcp/.venv/bin/qnx-mcp",
      "env": { "QNX_SDP_DIR": "/home/you/qnx800" }
    }
  }
}
```

> **Why stdout must stay clean.** With the stdio transport, the server's stdout *is* the JSON-RPC channel, so a single stray `print()` corrupts the session. `qnx-mcp` logs only to stderr, and the test `test_stdio_transport_keeps_stdout_clean_and_serves_tools` enforces this by driving the real server through the official MCP client.

---

## Step 3 — Smoke-test native QNX 8.0 pulses and slog2 via MCP (≈5 min)

`samples/hello_rt/main.c` uses QNX-native primitives: `ChannelCreate`, `ConnectAttach`, `MsgSendPulse` → `MsgReceivePulse`, a named thread, and an `slog2` buffer set called `qnx_mcp_hello`.

### 3.1 Ask your agent

> *"Run qnx_env_check, then compile samples/hello_rt with qnx_compile, deploy and run it, and show me its slog2 line."*

### 3.2 What each tool returns 🧪

**`qnx_env_check`** returns `summary.ready == true` when the SDP and the target are both good:

```json
{
  "sdp_dir": "/root/qnx800",
  "host_toolchain": { "ok": true, "tools": { "qcc": "/root/qnx800/host/linux/x86_64/usr/bin/qcc",
                      "mkqnximage": "/root/qnx800/host/common/bin/mkqnximage", "traceprinter": "…" },
                      "qcc_targets": ["gcc_ntoaarch64le", "gcc_ntoaarch64le_cxx", "gcc_ntoaarch64le_gpp",
                                      "gcc_ntox86_64", "gcc_ntox86_64_cxx", "gcc_ntox86_64_gpp"] },
  "target": { "endpoint": "root@127.0.0.1:2222", "reachable": true,
              "uname": { "raw": "QNX qnxmcp 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64", "sysname": "QNX",
                         "release": "8.0.0", "machine": "x86_64", "is_qnx8": true },
              "remote_workdir": "/data/qnx-mcp", "remote_workdir_exists": true, "hint": null },
  "summary": { "host_sdp_ok": true, "target_ok": true, "target_is_qnx8": true, "ready": true }
}
```

**`qnx_compile(project_dir="samples/hello_rt", clean_first=true)`** runs `make` inside `qnxsdp-env.sh` with `ARCH=x86_64`. That expands to `qcc -Vgcc_ntox86_64 ... -lslog2`. On success, `artifacts[]` lists every new ELF, each passed through the QNX ELF check:

```json
{ "ok": true, "returncode": 0, "diagnostics": [], "error_count": 0,
  "artifacts": [ { "path": "/root/qnx-mcp/samples/hello_rt/hello_rt", "qnx_elf": true, "machine": "x86_64",
                   "type": "DYN", "interpreter": "/usr/lib/ldqnx-64.so.2", "note": "QNX ELF for x86_64" } ],
  "next_step": "Deploy an artifact with qnx_deploy_and_run." }
```

**`qnx_deploy_and_run(local_binary=".../hello_rt")`** checks the ELF *before* anything is copied: wrong CPU, or a Linux `ld-linux` interpreter, is refused with a `qcc -Vgcc_nto…` hint. It then uploads to `/data/qnx-mcp/hello_rt`, runs `chmod +x`, and runs it with shell-quoted arguments. The pulse code (`_PULSE_CODE_MINAVAIL + 7`) and value (`0x2026`) are fixed by the program:

```json
{ "stage": "exec", "remote_binary": "/data/qnx-mcp/hello_rt", "upload_method": "scp",
  "elf_check": { "ok": true, "reason": "QNX ELF for x86_64", "elf": { "machine": "x86_64",
                 "interpreter": "/usr/lib/ldqnx-64.so.2", "note_owners": ["GNU", "QNX"], "is_qnx": true, "…": "…" } },
  "ok": true, "returncode": 0,
  "stdout": "QNX 8.0 smoke OK: pid=52174869 pulse_code=7 pulse_val=0x2026\n" }
```

**`qnx_read_slog2(contains="hello_rt pulse verified")`** returns structured entries:

```json
{ "ok": true, "count": 1, "parsed_count": 1, "entries": [ {
    "timestamp": "Dec 02 01:09:55.318", "buffer_set": "qnx_mcp_hello", "pid": 52174869, "buffer": "smoke",
    "severity": "INFO", "severity_level": 5, "code": 1,
    "message": "hello_rt pulse verified: code=7 value=0x2026", "parsed": true } ] }
```

The tool runs `slog2info -S`, which prints each line's severity (`SLOG2_INFO`, `SLOG2_ERROR`, …), so `severity` is filled in and `min_severity` filters on it. On the reference VM, `qnx_read_slog2(min_severity="ERROR", tail=200)` returns exactly the 14 boot-time `SLOG2_ERROR` lines of `devb_eide`, with `unknown_severity_count: 0`. A line that still arrives without a severity is kept under `min_severity` and counted in `unknown_severity_count`; `keep_unknown_severity=false` drops such lines and reports `dropped_unknown_severity_count`. Lines in a layout the parser doesn't recognize are returned as `{"raw": ..., "parsed": false}` rather than dropped.

### 3.3 Verify everything at once, and capture your own evidence 🧪

```bash
.venv/bin/python scripts/verify_live_mcp.py --save-fixtures
```

This script launches the server over stdio **with the official MCP client SDK** (just as your agent does). It then calls `qnx_env_check` → `qnx_qemu_status` → `qnx_compile` → `qnx_deploy_and_run` → `qnx_inspect_pidin` → `qnx_read_slog2` → `qnx_capture_trace` and asserts QNX 8.0 facts at each step. It writes `docs/captures/verify_live_mcp.json` (every request and response) and, with `--save-fixtures`, raw target output into `tests/fixtures/live/`. Re-run `pytest` and the 5 live-fixture tests now run against your VM's real output.

Real output from the reference run (trimmed):

```
=== 1. qnx_env_check ===
  [PASS] host SDP 8.0 toolchain - /root/qnx800/host/linux/x86_64/usr/bin/qcc
  [PASS] target is QNX 8.0 - QNX qnxmcp 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64
=== 2. qnx_qemu_status ===
  [PASS] io-sock running - ['163853 io-sock']
  [PASS] non-loopback interface up - lo0=['127.0.0.1'], vtnet0=['10.0.2.15']
  [PASS] only the configured VM is described - vm_dir=/root/qnxvm-mcp, other VMs: 1 port(s), no details
=== 4. qnx_deploy_and_run hello_rt ===
  [PASS] pulse round-trip printed - QNX 8.0 smoke OK: pid=52174869 pulse_code=7 pulse_val=0x2026
=== 5. qnx_inspect_pidin ===
  [PASS] full thread table parsed - 21 processes / 116 threads
  [PASS] thread names, last CPU and runmasks parsed - procnto-smp-instr/idle_cpu_0 cpu=0 rmsk=0x00000001, …
=== 6. qnx_read_slog2 ===
  [PASS] slog2 severity read (slog2info -S) - INFO
  [PASS] min_severity=ERROR filters on real severities - 14 entries at ERROR or worse
=== 7. qnx_capture_trace ===
  [PASS] kernel events parsed - 23623 events, classes=['THREAD', 'KER_CALL', 'KER_EXIT', 'COMM', 'SYSTEM', 'INTERRUPT']
  [PASS] remote .kev removed after decoding
  [PASS] no unparsed trace lines to speak of - 0
  [PASS] structural advisories returned - NO_ISSUES
raw fixtures saved to tests/fixtures/live
live verification: 29 passed, 0 warnings, 0 failed
```

Exit codes are 0 (all passed), 1 (a step failed, with the failing assertion printed), or 2 (environment not ready). On a host without the SDP or VM, it stops at step 1 with a diagnosis:

```
[WARN] host SDP 8.0 toolchain - QNX SDP environment script not found at /root/qnx800/qnxsdp-env.sh. ...
[WARN] target reachable over SSH - ssh: connect to host 127.0.0.1 port 2222: Connection refused
Environment not ready: install QNX SDP 8.0 and boot the QNX 8.0 QEMU VM (scripts/bootstrap_qnx_qemu.sh), then re-run.
```

---

## Step 4 — Port a Linux utility to QNX OS 8.0 (≈10 min)

`samples/linux_port_demo/ring_server.c` is typical Linux code: a UDP echo ring whose receiver thread pins itself to CPU 0 with `cpu_set_t` + `sched_setaffinity()`, switches to `SCHED_RR` priority 15, waits with `epoll`, names itself with `prctl(PR_SET_NAME)` and logs to `syslog`. It also uses `#define _GNU_SOURCE` and a Makefile without `-lsocket`. On Linux it prints `sent=5 received=5 OK`, and a test checks that it still does.

Run the whole loop as one repeatable script (it works on a scratch copy, so `samples/` is never modified):

```bash
.venv/bin/python scripts/demo_port_loop.py            # 🧪 full live loop
.venv/bin/python scripts/demo_port_loop.py --offline  # ✅ audit + lookup steps only, no QNX needed
```

…or let your agent drive it with the bundled prompt (see Step 6). Here is each step.

### 4.1 Audit ✅

`qnx_port_audit(repo_dir="samples/linux_port_demo")`. Real response summary:

```json
{
  "finding_count": 16,
  "summary": {
    "by_severity": { "info": 2, "error": 14 },
    "by_rule": { "QNX8-AFFINITY-004": 4, "QNX8-EPOLL-002": 6, "QNX8-PRCTL-018": 3, "QNX8-QNXSOURCE-031": 1,
                 "QNX8-SOCK-001": 1, "QNX8-SYSLOG-036": 1 }
  }
}
```

Real findings, from the `--offline` demo run:

```
ring_server.c:15  QNX8-QNXSOURCE-031   #define _GNU_SOURCE
ring_server.c:24  QNX8-EPOLL-002       #include <sys/epoll.h>
ring_server.c:25  QNX8-PRCTL-018       #include <sys/prctl.h>
ring_server.c:27  QNX8-SYSLOG-036      #include <syslog.h>
ring_server.c:44  QNX8-AFFINITY-004    cpu_set_t cpuset;
ring_server.c:45  QNX8-AFFINITY-004    CPU_ZERO(&cpuset);
ring_server.c:46  QNX8-AFFINITY-004    CPU_SET(0, &cpuset);
ring_server.c:47  QNX8-AFFINITY-004    if (sched_setaffinity(0, sizeof(cpuset), &cpuset) != 0) {
ring_server.c:61  QNX8-PRCTL-018       prctl(PR_SET_NAME, "ring_rx");
ring_server.c:64  QNX8-EPOLL-002       int ep = epoll_create1(EPOLL_CLOEXEC);
ring_server.c:69  QNX8-EPOLL-002       struct epoll_event ev = {.events = EPOLLIN, .data.fd = g_sock};
ring_server.c:70  QNX8-EPOLL-002       epoll_ctl(ep, EPOLL_CTL_ADD, g_sock, &ev);
ring_server.c:72  QNX8-EPOLL-002       epoll_ctl(ep, EPOLL_CTL_ADD, g_stop_pipe[0], &ev);
ring_server.c:77  QNX8-EPOLL-002       int n = epoll_wait(ep, events, 2, 1000);
ring_server.c:117 QNX8-PRCTL-018       prctl(PR_SET_NAME, "ring_main");
Makefile:12  QNX8-SOCK-001        $(CC) $(CFLAGS) $< -o $@
```

The missing `-lsocket` is a **project-level** check. The sources call socket APIs, no build file links `libsocket`, so the finding cites the Makefile's link line and gives the call site as evidence:

```json
{
  "file": "Makefile", "line": 12, "snippet": "$(CC) $(CFLAGS) $< -o $@",
  "rule_id": "QNX8-SOCK-001", "severity": "error", "category": "networking",
  "title": "Missing -lsocket linker flag for QNX io-sock",
  "qnx8_fix": "Add `-lsocket` to LDLIBS/LDFLAGS, or `target_link_libraries(<tgt> PRIVATE socket)` in CMake.",
  "message": "sources call socket APIs but no build file links -lsocket",
  "evidence": { "file": "ring_server.c", "line": 119, "snippet": "int sock = socket(AF_INET, SOCK_DGRAM, 0);" }
}
```

The auditor strips C comments and ignores text inside string literals. The file's header comment mentions epoll and `sched_setaffinity()`, and log messages such as `"ring_server: epoll_create1 failed: %s"` contain API names; none of them produces a false positive. `#include <syslog.h>` gets a single `info` finding, `QNX8-SYSLOG-036`: QNX 8.0's libc has `syslog()`, so it would work, but slog2 is QNX's native system log, with real severities that `slog2info -S` and `qnx_read_slog2` read. The rule carries a `slog2_register` + `slog2f` example, and the port moves logging to slog2.

### 4.2 Look up the fix ✅

`qnx_lookup_porting_rule(query="timerfd_create", limit=1)`. Real response (abridged to the key fields):

```json
{
  "query": "timerfd_create", "rule_count": 36, "match_count": 1,
  "matches": [ {
    "id": "QNX8-TIMERFD-014", "title": "timerfd_create() is Linux-only",
    "category": "event-loop", "severity": "error",
    "qnx8_fix": "Use timer_create(CLOCK_MONOTONIC, &ev, &tid) with SIGEV_PULSE_INIT(&ev, coid, prio, code, 0) and receive expirations with MsgReceivePulse(); in a poll() loop, derive the poll timeout from the next deadline instead.",
    "score": 23 } ]
}
```

Queries can be API names, headers, raw compiler or linker errors (`"cannot find -lrt"`), rule IDs, or topics (`"cpu affinity"`). The full knowledge base is available as the MCP resource `qnx://porting-guide`.

### 4.3 Compile → read hints → patch → compile again 🧪

| Iteration | Code state | `qnx_compile` result | Rule IDs on the diagnostics |
|---|---|---|---|
| 1 | original | `fatal error: sys/epoll.h: No such file or directory` | `QNX8-EPOLL-002` |
| 2 | source ported, Linux Makefile | link fails: `undefined reference to 'recv'`, `'slog2_register'`, `'slog2f'` | `QNX8-SOCK-001`, `QNX8-SLOG2-008` |
| 3 | source + Makefile ported | `ok: true`, `artifacts[0].qnx_elf: true` | none |

Each compiler and linker diagnostic is parsed (`file`, `line`, `col`, `level`, `message`) and tagged with `rule_ids`. The full matching rules are attached as `porting_hints`, so an agent can fix code without guessing. Real `diagnostics` from iterations 1 and 2:

```json
{ "iteration_1": [ { "file": "ring_server.c", "line": 24, "col": 10, "level": "fatal error",
                     "message": "sys/epoll.h: No such file or directory", "rule_ids": ["QNX8-EPOLL-002"] } ],
  "iteration_2": [ { "file": "ring_server.c", "line": 0, "col": 0, "level": "linker error",
                     "message": "undefined reference to `recv'", "rule_ids": ["QNX8-SOCK-001"] },
                   { "file": "ring_server.c", "line": 0, "col": 0, "level": "linker error",
                     "message": "undefined reference to `slog2_register'", "rule_ids": ["QNX8-SLOG2-008"] } ] }
```

**Source patch** (excerpts of `samples/linux_port_demo_ported/ring_server.c`):

```c
/* QNX8-EPOLL-002: epoll -> POSIX poll(), plus a self-pipe for shutdown */
struct pollfd pfds[2] = { {.fd = g_sock, .events = POLLIN}, {.fd = g_stop_pipe[0], .events = POLLIN} };
int n = poll(pfds, 2, 1000);

/* QNX8-AFFINITY-004: cpu_set_t/sched_setaffinity -> runmask. In the receiver thread itself:
   a runmask applies to the calling thread only. */
#include <sys/neutrino.h>
if (ThreadCtl(_NTO_TCTL_RUNMASK, (void *)(uintptr_t)RUNMASK_CPU0) == -1) { /* log via slog2 */ }

/* prctl(PR_SET_NAME) equivalent, visible in pidin */
pthread_setname_np(pthread_self(), "ring_rx");

/* structured logging that slog2info / qnx_read_slog2 can read */
slog2f(g_log, 2, SLOG2_INFO, "ring_server: rx #%d '%s'", g_received, buf);
```

The receiver thread is created with `PTHREAD_EXPLICIT_SCHED`, `SCHED_RR`, priority 15, so you can see it in `pidin` as `15r`.

> **A runmask mistake `pidin` caught.** Our first port called `ThreadCtl(_NTO_TCTL_RUNMASK)` once in `main()`, assuming the receiver would inherit it. `qnx_inspect_pidin` showed `ring_rx` with `runmask: "0x00000003"`, last on CPU 1. A new thread starts with its creator's *inherit mask*, not its runmask. Setting the runmask in the receiver, as the Linux code does with `sched_setaffinity()`, gives `0x00000001`. (`_NTO_TCTL_RUNMASK_GET_AND_SET_INHERIT` sets the calling thread's runmask *and* the inherit mask that threads it creates later start with.)

QNX 8.0 removed Adaptive Partitioning (APS), so CPU budgeting is done with priorities, `SCHED_SPORADIC`, and runmasks (rule `QNX8-APS-003`).

**Makefile patch** (real diff of the build lines):

```diff
-CFLAGS ?= -O2 -Wall
+CFLAGS  ?= -O2 -Wall -Wextra -std=gnu11
+CFLAGS  += -D_QNX_SOURCE
+LDLIBS  := -lsocket -lslog2
 ...
-	$(CC) $(CFLAGS) $< -o $@
+	$(CC) $(CFLAGS) $< -o $@ $(LDLIBS)
```

After the patch, `qnx_port_audit` on the ported tree reports **0 findings**, and `qnx_compile` returns `ok: true` with a QNX x86_64 ELF (iteration 3).

If your port keeps the Linux code under `#ifdef __linux__` (as the bundled prompt asks), the audit still lists those lines, but as `info`, with `"not_compiled_on_qnx": true` and their `original_severity`: QNX never compiles them. The auditor follows `#if`/`#ifdef`/`#elif`/`#else` nesting; a condition it can't decide is audited at full severity. `QNX8-LINUXGUARD-035` flags an `#ifdef __linux__` only when its `#if` chain has no explicit QNX branch such as `#elif defined(__QNX__)`.

> **Makefile gotcha we hit while building this codelab:** writing `CC ?= qcc ...` does **not** work. GNU make predefines `CC = cc`, so `?=` never assigns, and the "QNX" build silently uses the host compiler (which *has* `<sys/epoll.h>`). Use `CC := qcc -Vgcc_ntox86_64`.

### 4.4 Run it live and verify 🧪

```text
qnx_deploy_and_run(local_binary=<artifact>, args=["-n","5","-i","50"])
  → returncode 0, stdout "ring_server on QNX: port=23617 runmask=0x1 sent=5 received=5 OK\n"

qnx_deploy_and_run(local_binary=<artifact>, args=["-n","3","-i","200","-H","5000"], background=true)
  → { "ok": true, "stage": "spawn", "pid": 52781077, "output_file": "/data/qnx-mcp/ring_server.out" }

qnx_inspect_pidin(pid=52781077)
  → { "ok": true, "count": 2, "summary": { "thread_count": 2, "process_count": 1,
                                           "states": { "NANOSLEEP": 1, "SIGWAITINFO": 1 } },
      "threads": [
        { "pid": 52781077, "tid": 1, "name": "ring_server", "thread_name": "ring_main", "priority": "10r",
          "priority_num": 10, "policy": "RR", "state": "NANOSLEEP", "last_cpu": 1, "blocked_on": "",
          "runmask": "0x00000003", "inherit_mask": "0x00000003", "runmask_cpus": [0, 1] },
        { "pid": 52781077, "tid": 2, "name": "ring_server", "thread_name": "ring_rx", "priority": "15r",
          "priority_num": 15, "policy": "RR", "state": "SIGWAITINFO", "last_cpu": 0, "blocked_on": "",
          "runmask": "0x00000001", "inherit_mask": "0x00000003", "runmask_cpus": [0] } ] }

qnx_read_slog2(buffer_filter="ring_server", tail=20)
  → entries[].severity "INFO"; entries[].message: "ring_server: started pid=52781077 port=61501 runmask=0x1 count=3",
                       "ring_server: rx #1 'ring 0'", "ring_server: rx #2 'ring 1'", "ring_server: rx #3 'ring 2'",
                       "ring_server: holding 5000 ms for inspection", "ring_server: done sent=3 received=3"
```

The datagrams travel through **io-sock** on the loopback interface, which is why the link needs `-lsocket`. `ring_rx` is the receiver: explicit `SCHED_RR` priority 15 (`15r`), runmask `0x00000001` (`runmask_cpus: [0]`) and last seen on CPU 0, the QNX equivalent of the Linux code's `sched_setaffinity()` to CPU 0. `ring_main` keeps the default runmask.

---

## Step 5 — Inspect real-time scheduling (≈3 min) 🧪

### 5.1 `qnx_inspect_pidin`

`pidin -F '%a %b %N %h %p %J %l %B %i'` (process name, thread name, priority, state, last CPU, blocked-on, runmask and inherit mask) is parsed into rows and summarized:

```json
{ "ok": true, "count": 16, "summary": { "thread_count": 16, "process_count": 1,
                                        "states": { "RECEIVE": 7, "INTR": 4, "RUNNING": 2, "READY": 1, "NANOSLEEP": 1, "???": 1 } },
  "threads": [ { "pid": 1, "tid": 1, "name": "procnto-smp-instr", "thread_name": "idle_cpu_0", "priority": "0f",
                 "priority_num": 0, "policy": "FIFO", "state": "RUNNING", "last_cpu": 0, "blocked_on": "",
                 "runmask": "0x00000001", "inherit_mask": "0x00000003", "runmask_cpus": [0] },
               { "pid": 1, "tid": 2, "name": "procnto-smp-instr", "thread_name": "idle_cpu_1", "priority": "0f",
                 "priority_num": 0, "policy": "FIFO", "state": "READY", "last_cpu": 1, "blocked_on": "",
                 "runmask": "0x00000002", "inherit_mask": "0x00000003", "runmask_cpus": [1] }, "…" ] }
```

That's `qnx_inspect_pidin(process_filter="procnto")` on the reference VM. Unfiltered, the same VM shows 21 processes and 116 threads. Policy letters map as `f`=FIFO, `r`=RR, `o`=OTHER, `s`=SPORADIC. Filter with `process_filter` (a substring of the process *or* thread name, e.g. `"ring_rx"`) or `pid`. Columns are cut where `pidin`'s header puts them, because thread names can contain spaces (`io-sock main`); `runmask_cpus` decodes the runmask, and `last_cpu` is `null` when `pidin` reports no CPU (`65535`).

### 5.2 `qnx_capture_trace`

```text
qnx_capture_trace(command="/data/qnx-mcp/hello_rt", duration_s=2)
```

On the target, the tool starts `tracelogger -w -s 3 -f /data/qnx-mcp/qnxmcp_trace.kev`, runs your command, and waits for the logger to finish. It then pulls the `.kev` file to `~/.cache/qnx-mcp/traces/` (over `ssh cat`, so no sftp-server is needed), decodes it with the **host** `traceprinter` from SDP 8.0 (falling back to the copy in the target image), and deletes the `.kev` from the guest's small `/data` (`remote_kev_removed: true`). The result is a **structural** summary:

```json
{ "ok": true, "decoder": "host traceprinter (QNX SDP 8.0)", "command_exit_code": 0, "kev_bytes": 911978,
  "remote_kev_removed": true,
  "summary": {
    "header": { "sysname": "QNX", "nodename": "qnxmcp", "sys_release": "8.0.0", "machine": "x86pc", "cpu_num": "2",
                "tracelogger_args": "tracelogger -w -s 3 -f /data/qnx-mcp/qnxmcp_trace.kev" },
    "event_count": 23623,
    "event_classes": { "THREAD": 10351, "KER_CALL": 4171, "KER_EXIT": 4153, "COMM": 2597, "SYSTEM": 1646,
                       "INTERRUPT": 391, "CONTROL": 173, "PROCESS": 141 },
    "process_count": 26, "thread_count": 129, "focus_pids": [52408343],
    "thread_state_transitions": { "RUNNING": 4008, "READY": 3202, "INTR": 1013, "RECEIVE": 984, "REPLY": 750,
                                  "MUTEX": 44, "…": "…" },
    "threads": [ { "pid": 52408343, "tid": 1, "process": "data/qnx-mcp/hello_rt", "thread_name": "mcp_smoke_rt",
                   "states": { "RUNNING": 99, "READY": 98, "REPLY": 70 }, "priorities_seen": [10, 20],
                   "policies_seen": ["RR"], "cpus_seen": [0, 1], "runmask_calls": [], "cpus_after_runmask": null,
                   "sched_set_calls": [], "focus": true },
                 "…" ],
    "ipc": { "sends": 749, "receives": 926, "replies": 664, "pulses": 532, "message_kernel_calls": { "…": "…" } },
    "synchronization": { "mutex_block_transitions": 44, "condvar_wait_transitions": 50,
                         "threads_blocked_on_mutex": [ { "thread": "system/bin/io-sock tid 20 (pf purge)", "count": 29 }, "…" ] },
    "advisory_scope": "focus",
    "advisories": [
      { "level": "info", "code": "NO_ISSUES",
        "message": "No mutex blocking or priority-inverted send chains were observed in the focus process." } ],
    "system_advisories": [
      { "level": "info", "code": "MUTEX_CONTENTION", "rule_id": "QNX8-PIMUTEX-030",
        "message": "44 transitions into the MUTEX-blocked state across 4 thread(s): system/bin/io-sock tid 20 (pf purge), … QNX mutexes are priority-inheriting by default; …" },
      { "level": "info", "code": "PRIORITY_INHERITANCE_BOOST", "message": "Threads changed priority while other threads were mutex-blocked, …" },
      { "level": "info", "code": "SCHEDULING_CHANGES", "message": "The workload changed scheduling parameters or thread control settings during the trace …" } ],
    "unparsed_lines": 0, "detail_lines": 18969,
    "license_note": "Structural summary only: no timing, latency or throughput figures are computed or reported (QNX non-commercial license: no comparative performance benchmarks)." } }
```

`advisories` are about the **focus** process (the command's program, or `focus=`); what other processes did during the capture goes to `system_advisories`, always at `info` level, so io-sock's own mutex traffic is never presented as a problem in your program. Kernel-call events carry no caller pid/tid, so the parser attributes each one to the thread `RUNNING` on that CPU. For the ported `ring_server` (`demo_port_loop.py` step 10) that shows the pinning directly:

```json
{ "thread_name": "ring_rx", "priorities_seen": [15], "policies_seen": ["RR"], "cpus_seen": [0],
  "runmask_calls": [ { "mask": "0x1", "ret": 0 } ], "cpus_after_runmask": [0], "sched_set_calls": [], "focus": true }
```

`unparsed_lines` counts only lines that fit no known shape; message payloads and argument details (`rmsg[0]:…`, `itime->…`) are counted as `detail_lines`.

| Advisory code | Fires when | What to do |
|---|---|---|
| `MUTEX_CONTENTION` | threads entered the MUTEX-blocked state (`warning` for the focus process) | shorten critical sections; keep QNX's default priority inheritance (`QNX8-PIMUTEX-030`) |
| `PRIORITY_INHERITANCE_BOOST` | a thread ran at several priorities while others were mutex-blocked | expected PI behavior; confirms an owner was boosted |
| `HIGH_PRIORITY_CLIENT_BLOCKED` | a priority ≥ 50 thread went SEND/REPLY-blocked | QNX servers inherit client priority on `MsgReceive()`; make sure the server isn't blocked on lower-priority work |
| `CONDVAR_HEAVY` | many CONDVAR waits | consider pulses or message passing for hand-offs |
| `SCHEDULING_CHANGES` | a `ThreadCtl(_NTO_TCTL_RUNMASK)` or `SchedSet` call during the trace | check `threads[].runmask_calls` / `sched_set_calls`, then `runmask_cpus` and priority in `qnx_inspect_pidin` |
| `NO_ISSUES` | none of the above in the focus process | nothing to do |
| `NO_EVENTS` | nothing decoded | check `tracelogger` is in the image and the traceprinter version matches the target |

The unit test `test_summary_contains_no_timing_or_benchmark_figures` checks that the summary never contains latency, throughput, or duration figures.

---

## Step 6 — Let the agent do the whole loop, and CMake projects (≈2 min)

### 6.1 The bundled MCP prompt

`qnx-mcp` ships the prompt `port_linux_project_to_qnx(project_dir, arch="x86_64", binary_name="")`. In Claude Code, MCP prompts are slash commands:

```
/mcp__qnx-mcp__port_linux_project_to_qnx /home/you/myproject
```

The agent edits the project in place, so point it at a copy. To try it on this codelab's sample:

```bash
mkdir -p ~/qnx-demo && cp -r samples/linux_port_demo ~/qnx-demo/ring_server
cd ~/qnx-demo && claude        # then type the slash command below
```

```
/mcp__qnx-mcp__port_linux_project_to_qnx /home/you/qnx-demo/ring_server
```

It instructs the agent to run env check → audit → **compile the unmodified project once**, so the real `qcc`/linker errors and their rule IDs are on the table → lookup → patch (keeping `#ifdef __linux__` paths, pinning runmasks in the target thread itself, and moving `syslog()`/`printf` diagnostics to `slog2_register` + `slog2f` with `-lslog2`) → compile until clean and re-audit to confirm 0 error-severity findings → deploy → verify live with `pidin` (starting a short background hold run when needed so thread names, priorities and runmasks are captured), `slog2`, and a structural `qnx_capture_trace` summary → report rule IDs fixed and the live evidence. The server's instructions also tell the agent to prefer qnx-mcp and direct file tools, avoid shell detours, and not deploy ad-hoc probe binaries: "does QNX 8.0 have X?" is a `qnx_lookup_porting_rule` question.

### 6.2 CMake toolchain ✅

`qnx_generate_cmake_toolchain(output_path="/home/you/myapp", arch="aarch64le")`. Real response:

```json
{
  "ok": true,
  "path": "/home/you/myapp/qnx800-aarch64le.cmake",
  "arch": "aarch64le",
  "compiler_variant": "gcc_ntoaarch64le",
  "triplet": "aarch64-unknown-nto-qnx8.0.0",
  "bytes": 2238,
  "usage": "cmake -S . -B build-qnx-aarch64le -DCMAKE_TOOLCHAIN_FILE=/home/you/myapp/qnx800-aarch64le.cmake"
}
```

The generated file sets `CMAKE_SYSTEM_NAME QNX` and uses `qcc`/`q++` with `CMAKE_<LANG>_COMPILER_TARGET gcc_ntox86_64` or `gcc_ntoaarch64le`. The same variant is used for C++, so C++ code builds against QNX 8.0's default C++ runtime, libc++. `qcc -V` still lists `_gpp` variants (see Step 3), but the toolchain deliberately never selects them. It restricts find-root to `$QNX_TARGET`, defines `_QNX_SOURCE` by default (even when `-DCMAKE_CXX_FLAGS` is passed), and offers `-DQNX_LINK_SOCKET=ON`. It deliberately does **not** set `CMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY`, because that would make `check_function_exists(epoll_create)` succeed falsely. `samples/cmake_cxx_demo/` exercises this toolchain with C++17 (`libc++`), `io-sock`, and `slog2` for both `x86_64` and `aarch64le`. The same files are available as resources `qnx://toolchain/x86_64` and `qnx://toolchain/aarch64le`, and checked in under `toolchains/`.

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `QNX SDP environment script not found at …/qnxsdp-env.sh` | SDP not installed or not where expected | Install SDP 8.0; set `QNX_SDP_DIR` in the MCP `env` block |
| `ssh: connect to host 127.0.0.1 port 2222: Connection refused` | VM not booted, or it forwards a different port | Run `qnx_qemu_status`. It describes the QEMU process that forwards the configured port (`host_qemu_processes`, `vm_dir`); other VMs on the host appear only as their SSH ports in `other_qemu_ssh_ports`. If yours is one of those, set `QNX_SSH_PORT` accordingly |
| `Permission denied (publickey)` | Wrong key, or the image was built with a different `--ssh-ident` | `qnx-mcp` already uses the bootstrap's `~/.ssh/qnxvm_ed25519` when it exists, and `qnx_env_check` → `target.hint` names the key it tried. If you set `QNX_SSH_KEY`, it must be that key; otherwise rebuild the image with `FORCE_REBUILD=1` |
| `kex_exchange_identification: read: Connection reset by peer` | No sshd listening in the guest (QEMU accepts, then resets) | The stock sshd crashes at boot. Use the bootstrap's image (Step 1.3), and check `/tmp/sshd.log` and `pidin \| grep sshd` on the serial console |
| `Memory fault (core dumped)` after `---> Starting sshd` at boot | Stock sshd vs. RSA host key (expected) | Harmless with the bootstrap's image: the next line, `Starting sshd (qnx-mcp …)`, brings up the working one |
| QSC: `"allrepos" is null` | Package metadata never fetched | `qnxsoftwarecenter_clt … -mirror` (Step 1.2) |
| Bootstrap prints `Port 2222 is already in use` | Another project's VM | Reuse it (`QNX_SSH_PORT=2222`; `qnx-mcp` stays inside `/data/qnx-mcp`) or build a second one with `QNX_VM_DIR=~/qnxvm-mcp2 QNX_SSH_PORT=2223` |
| `scp: … sftp-server: not found` | Image lacks sftp-server (newer scp uses SFTP) | Handled automatically: upload falls back to `ssh 'cat > file'` (`upload_method: "ssh-cat"`) |
| `stage: elf_check` / "is a Linux ELF" | Built with host `gcc` | Rebuild with `qcc -Vgcc_ntox86_64`; check `CC :=` (not `?=`) in the Makefile |
| `architecture mismatch: binary is aarch64, target is x86_64` | Wrong variant or `QNX_ARCH` | Match `QNX_ARCH` to the target; for QEMU x86_64 use `gcc_ntox86_64` |
| qcc: `You don't have a valid license for this product` | qcc reads the activated license from `$HOME/.qnx/license`; a different `HOME` (sudo, CI, containers, test sandboxes) hides it | Run as the user who activated it, or copy `~/.qnx/license/` into that `HOME` |
| `undefined reference to 'socket'` | io-sock symbols are in libsocket | `-lsocket` (`QNX8-SOCK-001`) |
| `undefined reference to 'slog2_register'` | | `-lslog2` (`QNX8-SLOG2-008`) |
| `cannot find -lrt` | glibc-split library | Remove `-lrt`/`-ldl`; these functions are in QNX libc (`QNX8-LIBS-032`) |
| `implicit declaration of function 'pthread_setname_np'` | Strict `-std=c11` hides extensions | `-D_QNX_SOURCE` or `-std=gnu11` (`QNX8-QNXSOURCE-031`) |
| `tracelogger is not installed in the target image` | Minimal image | Add `tracelogger` to the image (`mkqnximage` snippets), or copy it from `$QNX_TARGET/x86_64` |
| Trace `NO_EVENTS` | traceprinter/target version mismatch, or truncated `.kev` | Use the SDP 8.0 host `traceprinter`; check `kev_bytes` and `tracelogger_log` in the response |
| slog2 entries with `"parsed": false` | Unfamiliar `slog2info` layout | The `raw` line is kept. Run `verify_live_mcp.py --save-fixtures` and open an issue with `tests/fixtures/live/slog2info.txt` |
| `No module named 'mcp.server.fastmcp'` (in your own servers) | mcp ≥ 2.0 renamed FastMCP to `MCPServer` | `qnx-mcp` imports either; for your code: `from mcp.server.mcpserver import MCPServer` |
| Agent shows "connection closed" right after start | Something printed to stdout | Never `print()` in an MCP stdio server; `qnx-mcp` logs to stderr (`QNX_MCP_LOG_LEVEL=DEBUG` to see more) |
| VM very slow | No `/dev/kvm` (TCG emulation) | Enable nested virtualization or run on bare metal; everything still works, just slower |

---

## Recap

You booted QNX OS 8.0 headless, connected an AI agent to it through 10 MCP tools, and ported a Linux program. The audit found it, compile hints guided each fix, and `poll()`, `ThreadCtl` runmasks, `-lsocket`, and `slog2` made it QNX-native. You then verified the port live with `pidin`, `slog2info`, and a structural kernel-trace summary.

**Next steps:** point `port_linux_project_to_qnx` at a small real-world C library, try `arch="aarch64le"` with the generated CMake toolchain on QNX hardware, and contribute porting rules (each rule carries its own example, so a new rule is tested automatically).
