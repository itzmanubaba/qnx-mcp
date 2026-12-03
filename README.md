# qnx-mcp: MCP Server & Autonomous Porting Workbench for QNX OS 8.0

[![ci](https://github.com/manvendersingh21/qnx-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/manvendersingh21/qnx-mcp/actions/workflows/ci.yml)

> **At a glance**
> - **10 MCP tools**, 3 resources and a porting prompt give any AI agent a real QNX SDP 8.0 toolchain (`qcc`, `traceprinter`) and a live QNX OS 8.0 target (`pidin`, `slog2info`, `tracelogger`, io-sock).
> - **36 `QNX8-*` porting rules** turn Linux APIs and `qcc`/linker errors into exact QNX OS 8.0 fixes (APS removed, `-lsocket`, runmasks, slog2).
> - **Live-verified on QNX OS 8.0** (QEMU x86_64, 2026-12-02): `verify_live_mcp.py` 29/29 and `demo_port_loop.py` 30/30 checks pass, and the transcripts are in [`docs/captures/`](docs/captures/).

**QNX Global Hackathon 2026 submission**
- **Primary category:** Developer Tooling & Host Tools
- **Bonus prizes:** Best Codelab / Tutorial ([`codelab/CODELAB.md`](codelab/CODELAB.md)), Best Use of QNX-Specific Technologies
- **Host:** Linux x86_64 + QNX SDP 8.0 · **Target:** QNX OS 8.0 on QEMU `x86_64` (or `aarch64le` hardware)

## Why

AI coding agents (Claude Code, Cursor, VS Code Copilot, JetBrains Junie, Windsurf) are bad at QNX. They reach for `<sys/epoll.h>`, `sched_setaffinity()` and glibc's socket linkage; they suggest QNX 7.x Adaptive Partitioning, which **QNX OS 8.0 removed**; and they get no feedback from `qcc`, `pidin`, `slog2info` or `tracelogger`.

**qnx-mcp** gives any MCP-compatible agent a real QNX SDP 8.0 toolchain and a live QNX OS 8.0 target, plus a 36-rule QNX 8.0 porting knowledge base that turns compiler errors into exact fixes.

## Architecture

```
 AI agent (Claude Code / Cursor / VS Code)
        │  MCP JSON-RPC over stdio  (stdout = protocol only; all logs → stderr)
        ▼
 ┌──────────────────────────── qnx-mcp (Python, src/qnx_mcp) ────────────────────────────┐
 │ server.py        10 tools · 3 resources · 1 prompt · Pydantic-validated inputs        │
 │ porting_kb.py    36 QNX 8.0 rules · comment/string-aware static auditor · -lsocket   │
 │                  project-level link check · Markdown porting guide                    │
 │ sdp_runner.py    `source qnxsdp-env.sh && qcc/make/cmake` · gcc + GNU-ld diagnostic   │
 │                  parser → diagnostics[].rule_ids + porting_hints                      │
 │ elf_check.py     pure-Python ELF check: QNX ldqnx interpreter / QNX note, CPU match,  │
 │                  rejects Linux ELFs before upload                                     │
 │ target_ssh.py    BatchMode SSH, scp → `ssh cat` fallback, quoted args, timeouts+slay, │
 │                  parsers: pidin · slog2info · uname · df · ifconfig (io-sock)         │
 │ trace_parser.py  traceprinter → structural summary + scheduling advisories           │
 │ toolchain.py     CMake toolchain generator (gcc_ntox86_64 / gcc_ntoaarch64le)        │
 └───────────────┬───────────────────────────────────────────────┬───────────────────────┘
                 │ host: QNX SDP 8.0                             │ SSH :2222 (QEMU hostfwd)
                 ▼                                               ▼
   qcc · q++ · make · traceprinter              QNX OS 8.0 guest: procnto-smp · io-sock · sshd
                                                pidin · slog2info · tracelogger · /data/qnx-mcp
```

## Tool reference (10 tools)

| # | Tool | Key inputs (validated) | What it does / returns |
|---|---|---|---|
| 1 | `qnx_env_check` | none | `QNX_HOST`/`QNX_TARGET`, paths of `qcc`, `q++`, `mkqnximage`, `traceprinter`, `qcc -V` targets; target `uname -a` parsed; `summary.ready` |
| 2 | `qnx_compile` | `project_dir`, `build_cmd="make"`, `arch`, `clean_first`, `timeout_s≤1800` | Builds inside `qnxsdp-env.sh`; `diagnostics[]` (compiler **and** linker) tagged with `rule_ids`, `porting_hints[]`, `artifacts[]` (ELF-checked) |
| 3 | `qnx_generate_cmake_toolchain` | `output_path`, `arch ∈ {x86_64, aarch64le}`, `overwrite` | Writes a QNX SDP 8.0 CMake toolchain (`CMAKE_SYSTEM_NAME QNX`, `-V` variant, find-root, `-D_QNX_SOURCE`) |
| 4 | `qnx_port_audit` | `repo_dir`, `max_findings` | Static scan of C/C++/Makefile/CMake/Autotools: `file:line`, snippet, rule, severity, QNX 8.0 fix; missing `-lsocket`/`-lslog2` detection. Code in branches QNX never compiles (`#ifdef __linux__`, nested `#if`/`#elif`/`#else`) is reported as `info` with `not_compiled_on_qnx` and its `original_severity` |
| 5 | `qnx_lookup_porting_rule` | `query` (API, header, error text, rule ID), `category`, `limit` | Ranked rules from the 36-rule KB |
| 6 | `qnx_deploy_and_run` | `local_binary`, `args[]≤64`, `timeout_s≤300`, `background` | ELF arch/OS check → upload to `/data/qnx-mcp` → `chmod +x` → run; stdout/stderr/exit code, or PID when `background` |
| 7 | `qnx_inspect_pidin` | `process_filter` (process or thread name), `pid` | `pidin` threads as JSON: `pid, tid, name, thread_name, priority, policy, state, last_cpu, blocked_on, runmask, inherit_mask, runmask_cpus` + state histogram |
| 8 | `qnx_read_slog2` | `tail≤2000`, `buffer_filter`, `min_severity`, `contains`, `keep_unknown_severity` | `slog2info -S` entries with real severities: `timestamp, buffer_set, pid, buffer, severity, code, message`; `min_severity` filters on them (lines without a severity are kept and counted, or dropped with `keep_unknown_severity=false`) |
| 9 | `qnx_capture_trace` | `command`, `duration_s≤30`, `focus` | `tracelogger` on target → `.kev` pulled to host (then deleted on the guest) → `traceprinter` → thread-state counts, IPC/pulse counts, mutex/condvar blocking; per thread the CPUs, policies and priorities seen plus its `ThreadCtl` runmask and `SchedSet` calls; advisories for the focus process, `system_advisories` (info) for the rest. **No timing figures.** |
| 10 | `qnx_qemu_status` | none | The QEMU process forwarding the configured SSH port (`vm_dir`, `hostfwd` ports; other VMs only as `other_qemu_ssh_ports`), SSH reachability, `uname`, `/data` free space, `ifconfig` interfaces, io-sock running |

**Resources:** `qnx://porting-guide` (Markdown, all 36 rules) · `qnx://toolchain/x86_64` · `qnx://toolchain/aarch64le`
**Prompt:** `port_linux_project_to_qnx(project_dir, arch, binary_name)`: audit → compile the unmodified project (real `qcc` diagnostics → rule IDs) → patch (incl. `syslog` → slog2) → compile until clean + re-audit (0 errors) → deploy → verify with `pidin` + `slog2` + `trace`.

## Quick start

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"    # or: uv venv --seed .venv
.venv/bin/pytest -q                                            # or: make check
.venv/bin/qnx-mcp audit samples/linux_port_demo                # direct CLI mode (bare `qnx-mcp` runs MCP stdio)
.venv/bin/python scripts/demo_port_loop.py --offline           # audit + lookup via real MCP calls, no QNX needed
# with QNX SDP 8.0 installed:
./scripts/bootstrap_qnx_qemu.sh && ~/qnxvm-mcp/run_headless.sh     # VM in ~/qnxvm-mcp, SSH on 127.0.0.1:2222
.venv/bin/qnx-mcp doctor                                       # quick CLI env check (SDP + QNX 8.0 target)
.venv/bin/python scripts/verify_live_mcp.py --save-fixtures
.venv/bin/python scripts/demo_port_loop.py
```

Register with Claude Code (`.mcp.json`):

```json
{ "mcpServers": { "qnx-mcp": {
    "command": "/home/you/qnx-mcp/.venv/bin/qnx-mcp",
    "env": { "QNX_SDP_DIR": "/home/you/qnx800" } } } }
```

Cursor (`.cursor/mcp.json`, same `mcpServers` shape) and VS Code (`.vscode/mcp.json`, top-level `"servers"` with `"type": "stdio"`) are in [Codelab Step 2.3](codelab/CODELAB.md#23-register-with-your-agent).

## Porting knowledge base (36 rules, QNX OS 8.0-specific)

| Category | Rules |
|---|---|
| networking (io-sock) | `-lsocket` (001) · `TCP_CORK`/`MSG_MORE` → `TCP_NOPUSH` (007) · `SO_REUSEPORT` BSD semantics (009) · `AF_UNIX` abstract names / `SO_PEERCRED` (010) · `<linux/*>`, `AF_NETLINK`, `AF_PACKET` (011) · `io-pkt` → `io-sock` (012) |
| event loop | `epoll` → `poll()`/`ionotify` (002) · `eventfd` → self-pipe/pulses (005) · `signalfd` → `sigwaitinfo` (013) · `timerfd` → `timer_create`+`SIGEV_PULSE` (014) · `inotify` caveats (015) |
| scheduling | **APS removed in 8.0** → priorities/`SCHED_SPORADIC`/runmasks (003) · `cpu_set_t`/`pthread_setaffinity_np` → `ThreadCtl(_NTO_TCTL_RUNMASK)` (004) · `SCHED_BATCH`/`IDLE`/`DEADLINE` (016) · `nice`/priority ranges, `PROCMGR_AID_PRIORITY` (017) · `prctl` → `pthread_setname_np`/`procmgr_ability` (018) |
| memory / libc | `execinfo.h` → `<backtrace.h>` (006) · `malloc_trim`/`mallinfo2` (019) · `endian.h` → `<gulliver.h>` (020) · `memfd_create` → `shm_open(SHM_ANON)` (021) · `gettid` (022) · `syscall()` (023) · `sysinfo`/`get_nprocs` (024) · `mremap`/`MAP_POPULATE` (026) |
| IPC / system | Linux `/proc` text files → `devctl(DCMD_PROC_*)` (025) · `splice`/`vmsplice` (027) |
| signals / timers | `SIGEV_THREAD_ID` (028) · `CLOCK_MONOTONIC_RAW`/`BOOTTIME` → `ClockCycles` (029) · `PTHREAD_PRIO_NONE` vs. default priority inheritance (030) |
| build system / logging | `-lslog2` (008) · `_GNU_SOURCE` vs `-D_QNX_SOURCE` (031) · `-lrt`/`-ldl` (032) · CMake `if(LINUX)` (033) · Autotools `--host=x86_64-pc-nto-qnx8.0.0` (034) · `#ifdef __linux__` with no QNX branch (035) · `syslog()` works, slog2 is native: `slog2_register`/`slog2f` (036) |

Every rule includes a triggering example. The test suite proves each rule fires on its own example (`test_rule_is_well_formed_and_fires_on_its_example[...]`).

## Evidence of QNX 8.0 usage (for judges)

| QNX OS 8.0 technology | Where it is used | Code |
|---|---|---|
| QNX SDP 8.0 `qnxsdp-env.sh`, `qcc -Vgcc_ntox86_64` / `-Vgcc_ntoaarch64le`, `q++` (libc++) | every build; toolchain generator; C++17 CMake sample | `sdp_runner.py`, `toolchain.py`, `samples/*/Makefile`, `samples/cmake_cxx_demo/`, `toolchains/` |
| `mkqnximage --type=qemu` QNX 8.0 image, QNX 8.0 `sshd-auth` buildfile patch | VM bootstrap | `scripts/bootstrap_qnx_qemu.sh` |
| Neutrino IPC: `ChannelCreate`, `ConnectAttach`, `MsgSendPulse`, `MsgReceivePulse` | smoke-test binary | `samples/hello_rt/main.c` |
| Runmasks: `ThreadCtl(_NTO_TCTL_RUNMASK)` (QNX replacement for `sched_setaffinity`) | ported demo; shown live by `pidin` (`runmask_cpus`) and the trace (`runmask_calls`) | `samples/linux_port_demo_ported/ring_server.c` |
| `slog2` (`slog2_register`, `slog2f`) + `slog2info -S` severities | sample logging; `qnx_read_slog2` parser and `min_severity` | samples, `target_ssh.parse_slog2info_output` |
| `pidin` (`-F '%a %b %N %h %p %J %l %B %i'`: thread names, FIFO/RR/OTHER/SPORADIC priorities, states, last CPU, runmask/inherit mask) | `qnx_inspect_pidin` | `target_ssh.parse_pidin_output` |
| `tracelogger` + `traceprinter` (`.kev` kernel event traces; kernel calls attributed to the thread running on each CPU) | `qnx_capture_trace` | `server.py`, `trace_parser.py` |
| io-sock (FreeBSD-derived stack, `libsocket`, `ifconfig` output) | `-lsocket` rule and auditor; `qnx_qemu_status` interface parser; demo UDP loopback | `porting_kb.py`, `target_ssh.parse_ifconfig_output` |
| QNX 8.0 scheduler changes (APS removed; `SCHED_SPORADIC`, priority inheritance) | KB rules 003/016/017/030; trace advisories | `porting_kb.py`, `trace_parser.py` |
| QNX ELF identification (`/usr/lib/ldqnx-64.so.2`, QNX note) | pre-deploy gate | `elf_check.py` |

**Live evidence:** `scripts/verify_live_mcp.py` and `scripts/demo_port_loop.py` drive the real server through the official MCP client SDK and save every request and response to `docs/captures/*.json`. With `--save-fixtures`, raw QNX output (`uname`, `pidin`, `slog2info`, `ifconfig`, `traceprinter`) goes to `tests/fixtures/live/`, and `tests/test_live_fixtures.py` then regression-tests the parsers against it.

### Verification status

| Gate | Status |
|---|---|
| `make check` (ruff lint + format, shellcheck, pytest), enforced in CI on every push | ✅ all tests pass (0 failed). Includes the live-fixture tests (parsers vs. real QNX 8.0 output in `tests/fixtures/live/`), repo invariants (`tests/test_repo_invariants.py`: script exec bits, `CC :=` in Makefiles, valid JSON in docs, no secrets) and, on a host with the SDP, `qcc -Werror` builds of the C samples |
| Real MCP stdio round trip (official client SDK) | ✅ in the unit suite and in `demo_port_loop.py --offline` (`docs/captures/demo_port_loop_offline.json`) |
| Live run on QNX 8.0 QEMU (`verify_live_mcp.py`, full `demo_port_loop.py`) | ✅ 2026-12-02, QNX SDP 8.0 + patch set 8.0.6, x86_64 QEMU (TCG): `verify_live_mcp.py` 29/29, `demo_port_loop.py` 30/30. Transcripts: `docs/captures/verify_live_mcp.json`, `docs/captures/demo_port_loop.json` |

Parser fixtures in `tests/fixtures/*.txt` are synthetic samples modeled on documented QNX output formats (see `tests/fixtures/README.md`). Live captures supersede them.

## < 3-minute demo script

| Time | Show | Say |
|---|---|---|
| 0:00–0:20 | Terminal: QEMU console running QNX 8.0; `claude mcp get qnx-mcp` shows it connected (`claude mcp list` would also print your other servers) | "A live QNX OS 8.0 VM, and Claude Code connected to it through qnx-mcp's 10 tools." |
| 0:20–0:45 | Agent: *"check the QNX environment"* → `qnx_env_check` JSON with `release: 8.0.0`, `ready: true` | "The agent sees the real SDP 8.0 toolchain and the target's `uname`. No guessing." |
| 0:45–1:15 | Off camera: `cp -r samples/linux_port_demo ~/qnx-demo/ring_server` (the agent edits in place). Then `/mcp__qnx-mcp__port_linux_project_to_qnx /home/you/qnx-demo/ring_server` → audit list (epoll, `sched_setaffinity`, missing `-lsocket`, `syslog` → slog2) | "Linux code. The audit cites file and line, with the QNX 8.0 fix for each." |
| 1:15–1:50 | The prompt compiles the unmodified code first: `sys/epoll.h` → `QNX8-EPOLL-002`; agent patches to `poll()`, `ThreadCtl(_NTO_TCTL_RUNMASK)` in the receiver, `slog2f`; `-lsocket -lslog2` (`QNX8-SOCK-001`/`QNX8-SLOG2-008`); build is clean | "Compiler and linker errors arrive with exact QNX hints, and the agent fixes them." |
| 1:50–2:20 | `qnx_deploy_and_run` → `sent=5 received=5 OK`; `qnx_inspect_pidin` shows `ring_rx` at `15r` with runmask `0x00000001` | "It runs on QNX through io-sock. pidin confirms the receiver thread at SCHED_RR priority 15, pinned to CPU 0." |
| 2:20–2:45 | `qnx_read_slog2` entries (severity `INFO`); `qnx_capture_trace` → `ring_rx`: `runmask_calls [0x1 → 0]`, `cpus_after_runmask [0]` | "slog2 confirms every hop. The kernel trace shows the receiver pinning itself and then running only on CPU 0: structure, no benchmarks." |
| 2:45–3:00 | `codelab/CODELAB.md` | "Everything is reproducible in a 35-minute codelab." |

Backup plan if the network is flaky: `scripts/demo_port_loop.py` replays the same loop deterministically.

## Project layout

```
src/qnx_mcp/          server, CLI, KB/auditor, SDP runner, SSH transport + parsers, ELF check, trace parser, toolchain
samples/hello_rt/     QNX-native pulses + slog2 smoke test
samples/cmake_cxx_demo/          QNX 8.0 CMake + C++17 (libc++) + io-sock + slog2 sample
samples/linux_port_demo/         intentionally Linux-only input
samples/linux_port_demo_ported/  the QNX 8.0 port (poll, runmask, -lsocket, slog2)
scripts/              bootstrap_qnx_qemu.sh · verify_live_mcp.py · demo_port_loop.py · _mcp_harness.py
toolchains/           generated CMake toolchains (x86_64, aarch64le), kept in sync by a unit test
codelab/CODELAB.md    35-minute tutorial
docs/captures/        MCP transcripts written by the scripts
tests/                pytest suite + fixtures
```

## Safety and compliance

- **Target safety:** remote writes are confined to `QNX_REMOTE_WORKDIR` (default `/data/qnx-mcp`). Workdirs equal to `/`, `/data`, or under `/data/aegis` are rejected at config load. File names are sanitized, every argument is `shlex.quote`d, NUL bytes are rejected, timeouts are clamped, and a timed-out program is `slay`ed.
- **Shared hosts:** `qnx_qemu_status` describes only the QEMU process that forwards the configured SSH port; other VMs on the host are reduced to their SSH port numbers, and the capture scripts redact even those. `qnx_capture_trace` deletes its `.kev` from the guest after decoding.
- **License:** this project complies with the QNX non-commercial license. It publishes no comparative OS performance benchmarks, and `qnx_capture_trace` deliberately computes no latency, duration, or throughput figures (enforced by a unit test).
- **MCP SDK:** tested with `mcp` 2.3.0 (`MCPServer`); falls back to `FastMCP` on mcp 1.x.

## License

MIT, see [LICENSE](LICENSE).
