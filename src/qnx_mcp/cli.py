"""Direct command-line interface for qnx-mcp tools.

When ``qnx-mcp`` is invoked with no arguments (the MCP stdio entrypoint),
:func:`qnx_mcp.server.main` launches the MCP server directly without importing
this module. Passing a subcommand (``qnx-mcp doctor``, ``qnx-mcp audit ...``)
runs the matching tool directly and prints JSON to stdout for quick human
testing and scripting.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import __version__
from .config import SUPPORTED_ARCHES
from .porting_kb import CATEGORIES
from .target_ssh import SLOG2_SEVERITIES


def _emit(payload: Any) -> None:
    sys.stdout.write(json.dumps(payload, indent=2) + "\n")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="qnx-mcp",
        description=(
            "QNX OS 8.0 MCP server and Linux-to-QNX porting workbench. "
            "Run with no arguments (or `qnx-mcp serve`) to start the MCP stdio server."
        ),
    )
    ap.add_argument("--version", action="version", version=f"qnx-mcp {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    sub.add_parser("serve", help="Start the MCP JSON-RPC stdio server")
    sub.add_parser("doctor", aliases=["env-check"], help="Verify QNX SDP 8.0 host tools and live target SSH")
    sub.add_parser("status", help="Inspect QEMU target health, /data free space, and io-sock interfaces")

    p_audit = sub.add_parser("audit", help="Statically audit a C/C++/Make/CMake project for QNX 8.0 issues")
    p_audit.add_argument("repo_dir", help="Project directory to audit")
    p_audit.add_argument("--max-findings", type=int, default=500)

    p_lookup = sub.add_parser("lookup", help="Search the 36-rule QNX OS 8.0 porting knowledge base")
    p_lookup.add_argument("query", help="API name, header, compiler error, topic, or rule ID")
    p_lookup.add_argument("--category", choices=CATEGORIES, default=None)
    p_lookup.add_argument("--limit", type=int, default=5)

    p_comp = sub.add_parser("compile", help="Cross-compile a project inside qnxsdp-env.sh")
    p_comp.add_argument("project_dir", help="Directory containing Makefile or CMakeLists.txt")
    p_comp.add_argument("--cmd", default="make", help="Build command (default: make)")
    p_comp.add_argument("--arch", choices=SUPPORTED_ARCHES, default=None)
    p_comp.add_argument("--clean", action="store_true", help="Run make clean before building")
    p_comp.add_argument("--timeout", type=int, default=300)

    p_tc = sub.add_parser("toolchain", help="Generate a QNX SDP 8.0 CMake toolchain file")
    p_tc.add_argument("output_path", help="Target .cmake file path or existing directory")
    p_tc.add_argument("--arch", choices=SUPPORTED_ARCHES, default="x86_64")
    p_tc.add_argument("--overwrite", action="store_true")

    p_dep = sub.add_parser("deploy", help="ELF-check, upload, and run a QNX binary on the target")
    p_dep.add_argument("local_binary", help="Path to a QNX ELF binary on the host")
    p_dep.add_argument("--background", action="store_true", help="Start detached and return its PID")
    p_dep.add_argument("--timeout", type=int, default=15)
    p_dep.add_argument("args", nargs="*", help="Arguments passed to the target binary (use `--` before flags)")

    p_pid = sub.add_parser("pidin", help="Inspect threads, priorities, last CPU, and runmasks on target")
    p_pid.add_argument("process_filter", nargs="?", default="", help="Process or thread name substring")
    p_pid.add_argument("--pid", type=int, default=None)

    p_log = sub.add_parser("slog2", help="Read structured slog2info -S entries from the target")
    p_log.add_argument("--tail", type=int, default=50)
    p_log.add_argument("--buffer", default="", help="Buffer set or buffer name substring")
    p_log.add_argument("--min-severity", choices=SLOG2_SEVERITIES, default=None)
    p_log.add_argument("--contains", default="", help="Message substring filter")
    p_log.add_argument("--drop-unknown-severity", action="store_true")

    p_tr = sub.add_parser("trace", help="Capture a structural tracelogger kernel summary (no timing figures)")
    p_tr.add_argument("remote_command", help="Command to execute on the target while tracing")
    p_tr.add_argument("--duration", type=int, default=2)
    p_tr.add_argument("--focus", default="")

    return ap


def run_cli(argv: list[str]) -> int:
    from . import server

    ap = build_parser()
    try:
        ns = ap.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 0

    cmd = ns.command
    if cmd == "serve":
        server._run_mcp_stdio()
        return 0
    if cmd in ("doctor", "env-check"):
        res = server.qnx_env_check()
        _emit(res)
        return 0 if res["summary"]["ready"] else 1
    if cmd == "status":
        res = server.qnx_qemu_status()
        _emit(res)
        return 0 if res["ssh_reachable"] else 1
    if cmd == "audit":
        _emit(server.qnx_port_audit(ns.repo_dir, max_findings=ns.max_findings))
        return 0
    if cmd == "lookup":
        _emit(server.qnx_lookup_porting_rule(ns.query, category=ns.category, limit=ns.limit))
        return 0
    if cmd == "compile":
        res = server.qnx_compile(
            ns.project_dir, build_cmd=ns.cmd, arch=ns.arch, clean_first=ns.clean, timeout_s=ns.timeout
        )
        _emit(res)
        return 0 if res["ok"] else 1
    if cmd == "toolchain":
        _emit(server.qnx_generate_cmake_toolchain(ns.output_path, arch=ns.arch, overwrite=ns.overwrite))
        return 0
    if cmd == "deploy":
        res = server.qnx_deploy_and_run(ns.local_binary, args=ns.args, timeout_s=ns.timeout, background=ns.background)
        _emit(res)
        return 0 if res["ok"] else 1
    if cmd == "pidin":
        res = server.qnx_inspect_pidin(process_filter=ns.process_filter, pid=ns.pid)
        _emit(res)
        return 0 if res["ok"] else 1
    if cmd == "slog2":
        res = server.qnx_read_slog2(
            tail=ns.tail,
            buffer_filter=ns.buffer,
            min_severity=ns.min_severity,
            contains=ns.contains,
            keep_unknown_severity=not ns.drop_unknown_severity,
        )
        _emit(res)
        return 0 if res["ok"] else 1
    if cmd == "trace":
        res = server.qnx_capture_trace(ns.remote_command, duration_s=ns.duration, focus=ns.focus)
        _emit(res)
        return 0 if res["ok"] else 1
    return 2
