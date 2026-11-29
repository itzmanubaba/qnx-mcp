# qnx-mcp — Autonomous Agent Engineering Specification

## 1. Mission
Build the first production-grade **Model Context Protocol (MCP) Server & Autonomous Linux-to-QNX Porting Workbench for QNX OS 8.0** running on this Linux server with a live QNX 8.0 QEMU x86_64 target. Pair it with a reproducible live demo harness and a publication-grade **Codelab** targeting the $3,500 Best Codelab / Tutorial prize.

## 2. Complete MCP Tool Surface to Implement & Harden

1. `qnx_env_check()` — Verifies `QNX_HOST`, `QNX_TARGET`, `qcc`, `mkqnximage`, `traceprinter`, and live SSH connectivity + `uname -a` on the QNX 8.0 target.
2. `qnx_compile(project_dir, build_cmd="make")` — Runs `qcc`/`make` under `qnxsdp-env.sh`, returns structured compiler/linker diagnostics enriched with exact QNX 8.0 fix hints from `porting_kb.py`.
3. `qnx_generate_cmake_toolchain(output_path, arch="x86_64")` — Emits a verified QNX SDP 8.0 CMake toolchain file (`x86_64` or `aarch64le`).
4. `qnx_port_audit(repo_dir)` — Static scanner flagging Linux-only APIs (`<sys/epoll.h>`, `<sys/eventfd.h>`, `<execinfo.h>`, `SCHED_APS`, `TCP_CORK`, `MSG_MORE`, missing `-lsocket`, `pthread_setaffinity_np`) with file:line citations and QNX 8.0 replacements.
5. `qnx_lookup_porting_rule(query)` — Searches the structured QNX 8.0 porting knowledge base (expand to >= 25 battle-tested rules covering headers, `io-sock`, threading/priorities, scheduling, IPC, signals, and CMake/Autotools).
6. `qnx_deploy_and_run(local_binary, args=[], timeout_s=15)` — SCPs binary to QNX 8.0 QEMU, sets `+x`, runs it, verifies ELF architecture, and returns stdout/stderr/exit code.
7. `qnx_inspect_pidin(process_filter="")` — Executes `pidin` on QNX 8.0 target and parses output into structured JSON (`pid`, `tid`, `name`, `priority`, `state`, `blocked_on`).
8. `qnx_read_slog2(tail=50, buffer_filter="")` — Executes `slog2info` on QNX 8.0 target and returns structured entries.
9. `qnx_capture_trace(command, duration_s=2)` — Orchestrates `tracelogger` on QNX 8.0 guest while running `command`, pulls `.kev` to Linux host, runs `traceprinter`, and returns a clean **structural summary** (thread states, IPC counts, mutex contention / priority-inheritance advisories — NO comparative benchmark numbers).
10. `qnx_qemu_status()` — Checks QEMU process health, SSH reachability, `/data` free space, and `io-sock` network status.

## 3. MCP Resources & Prompts
- Resource `qnx://porting-guide` — Full Markdown QNX 8.0 Linux-to-QNX porting guide.
- Resource `qnx://toolchain/x86_64` — Ready-to-use QNX SDP 8.0 CMake toolchain file.
- Prompt `port_linux_project_to_qnx` — Reusable MCP prompt instructing any client agent to run `qnx_port_audit` -> patch -> `qnx_compile` -> `qnx_deploy_and_run` -> verify `pidin` + `slog2`.

## 4. End-to-End Autonomous Porting Proof (Demo Anchor)
Use `samples/linux_port_demo/` (plus one real small upstream open-source C library like `cJSON` or `sds` cloned into a temp demo dir) to demonstrate the closed loop:
1. `qnx_port_audit` flags `<sys/epoll.h>`, `sched_setaffinity`, and missing `-lsocket`.
2. `qnx_compile` fails with structured diagnostics + exact QNX 8.0 hints.
3. Patch to POSIX `poll()` + QNX `ThreadCtl(_NTO_TCTL_RUNMASK)` + `-lsocket` + `slog2`.
4. `qnx_compile` succeeds cleanly for `x86_64-pc-nto-qnx8.0.0`.
5. `qnx_deploy_and_run` executes live on QNX 8.0 QEMU, verified via `qnx_inspect_pidin` and `qnx_read_slog2`.

## 5. Quality Gates
- >= 35 passing `pytest` unit tests (no QEMU required for unit suite).
- Live MCP client E2E verification script (`scripts/verify_live_mcp.py`) exercising the real MCP server over stdio against the live QNX 8.0 QEMU VM.
- Copy-pasteable `.mcp.json` configs for Claude Code, Cursor, and VS Code in `README.md` and `codelab/CODELAB.md`.
