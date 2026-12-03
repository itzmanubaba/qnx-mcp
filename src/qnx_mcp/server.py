"""qnx-mcp MCP server: QNX SDP 8.0 toolchain + live QNX OS 8.0 target controls.

stdout is reserved for MCP JSON-RPC (stdio transport). Everything diagnostic goes
to stderr through :mod:`logging`; subprocess output is always captured.
"""

from __future__ import annotations

import logging
import os
import re
import shlex
import sys
import time
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import Field

try:  # mcp >= 2.0
    from mcp.server.mcpserver import MCPServer as _MCPServer
except ImportError:  # pragma: no cover - mcp 1.x
    from mcp.server.fastmcp import FastMCP as _MCPServer

from . import __version__
from .config import QnxMcpConfig, load_config
from .elf_check import verify_qnx_binary
from .porting_kb import (
    CATEGORIES,
    PORTING_RULES,
    audit_directory,
    lookup_rules,
    porting_guide_markdown,
    summarize_findings,
)
from .sdp_runner import host_tool_check, run_in_sdp_env
from .target_ssh import (
    PIDIN_FORMAT,
    SLOG2_SEVERITIES,
    SLOG2INFO_CMD,
    deploy_and_run_binary,
    parse_df_output,
    parse_ifconfig_output,
    parse_pidin_output,
    parse_slog2info_output,
    parse_uname,
    split_sections,
    ssh_auth_hint,
    ssh_download,
    ssh_exec,
    summarize_threads,
)
from .toolchain import generate_cmake_toolchain, write_cmake_toolchain
from .trace_parser import LICENSE_NOTE, summarize_traceprinter_text

log = logging.getLogger("qnx_mcp")

INSTRUCTIONS = (
    "qnx-mcp connects you to a QNX SDP 8.0 toolchain and a live QNX OS 8.0 target (QEMU x86_64 or hardware). "
    "Start with qnx_env_check. To port Linux code: qnx_port_audit -> patch -> qnx_compile (read porting_hints) "
    "-> qnx_deploy_and_run -> verify with qnx_inspect_pidin and qnx_read_slog2. QNX 8.0 facts: io-sock needs "
    "-lsocket; epoll/eventfd/signalfd/timerfd do not exist; APS was removed (use priorities, SCHED_SPORADIC, "
    "runmasks via ThreadCtl(_NTO_TCTL_RUNMASK)); syslog() works but slog2 (slog2_register + slog2f, -lslog2) "
    "is the native log. Prefer qnx-mcp tools and direct file read/edit tools; avoid shell detours and "
    "do not deploy ad-hoc probe binaries to the guest."
)

try:
    mcp = _MCPServer("qnx-mcp", instructions=INSTRUCTIONS, version=__version__)
except TypeError:  # pragma: no cover - mcp 1.x FastMCP has no version kwarg
    mcp = _MCPServer("qnx-mcp", instructions=INSTRUCTIONS)
CFG: QnxMcpConfig = load_config()

Arch = Literal["x86_64", "aarch64le"]
Category = Literal[CATEGORIES]  # type: ignore[valid-type]
Severity = Literal[tuple(SLOG2_SEVERITIES)]  # type: ignore[valid-type]
NonEmpty = Annotated[str, Field(min_length=1, max_length=4096)]

ELF_MAGIC = b"\x7fELF"
_ARTIFACT_SKIP_PARTS = {"CMakeFiles", ".git", ".venv", "venv", "__pycache__"}


def _existing_dir(p: str) -> Path:
    path = Path(p).expanduser().resolve()
    if not path.is_dir():
        raise ValueError(f"directory does not exist: {path}")
    return path


def _find_elf_artifacts(root: Path, since: float, arch: str, limit: int = 20) -> list[dict]:
    out = []
    for f in sorted(root.rglob("*")):
        if len(out) >= limit:
            break
        try:
            if _ARTIFACT_SKIP_PARTS.intersection(f.relative_to(root).parts):
                continue
            if not f.is_file() or f.stat().st_mtime < since - 1 or f.suffix in (".o", ".a"):
                continue
            with open(f, "rb") as fh:
                if fh.read(4) != ELF_MAGIC:
                    continue
        except OSError:
            continue
        v = verify_qnx_binary(f, arch)
        elf = v.get("elf") or {}
        out.append(
            {
                "path": str(f),
                "qnx_elf": v["ok"],
                "machine": elf.get("machine"),
                "type": elf.get("type"),
                "interpreter": elf.get("interpreter"),
                "note": v.get("warning") or v.get("reason"),
            }
        )
    return out


# ============================================================================ tools


@mcp.tool()
def qnx_env_check() -> dict[str, Any]:
    """Verify the QNX SDP 8.0 host toolchain (QNX_HOST, QNX_TARGET, qcc, mkqnximage, traceprinter)
    and live SSH reachability + `uname -a` of the QNX OS 8.0 target."""
    host = host_tool_check(CFG)
    target = ssh_exec(CFG, "uname -a; echo __QNXMCP_WORKDIR__; ls -ld " + shlex.quote(CFG.remote_workdir) + " 2>&1")
    head, sep, tail = target["stdout"].partition("__QNXMCP_WORKDIR__")
    reachable = bool(sep) and target.get("returncode") != 255
    uname = parse_uname(head) if reachable else None
    workdir_line = tail.strip().splitlines()[0] if reachable and tail.strip() else ""
    return {
        "sdp_dir": str(CFG.sdp_dir),
        "host_toolchain": host,
        "target": {
            "endpoint": CFG.endpoint,
            "reachable": reachable,
            "uname": uname,
            "remote_workdir": CFG.remote_workdir,
            "remote_workdir_exists": reachable and workdir_line.startswith("d"),
            "stderr": target["stderr"][-1000:],
            "hint": None if reachable else ssh_auth_hint(CFG, target["stderr"]),
        },
        "summary": {
            "host_sdp_ok": host["ok"],
            "target_ok": reachable,
            "target_is_qnx8": bool(uname and uname["is_qnx8"]),
            "ready": host["ok"] and reachable and bool(uname and uname["is_qnx8"]),
        },
    }


@mcp.tool()
def qnx_compile(
    project_dir: Annotated[str, Field(min_length=1, description="Directory containing the Makefile/CMakeLists.txt")],
    build_cmd: Annotated[str, Field(min_length=1, max_length=2000, description="Shell build command")] = "make",
    arch: Annotated[Arch | None, Field(description="Exported as ARCH for the build (default: QNX_ARCH)")] = None,
    clean_first: bool = False,
    timeout_s: Annotated[int, Field(ge=5, le=1800)] = 300,
) -> dict[str, Any]:
    """Cross-compile with QNX SDP 8.0 (qcc/q++/make/cmake run inside qnxsdp-env.sh). Returns structured
    compiler + linker diagnostics, each tagged with QNX 8.0 porting rule IDs, plus porting_hints and the ELF
    artifacts produced (ready for qnx_deploy_and_run)."""
    root = _existing_dir(project_dir)
    arch = arch or CFG.default_arch
    cmd = build_cmd
    if clean_first:
        cmd = "make clean >/dev/null 2>&1; " + cmd
    start = time.time()
    res = run_in_sdp_env(CFG, cmd, cwd=root, timeout_s=timeout_s, extra_env={"ARCH": arch})
    res["project_dir"] = str(root)
    res["arch"] = arch
    res["artifacts"] = _find_elf_artifacts(root, start, arch) if res["ok"] else []
    if not res["ok"] and res["porting_hints"]:
        res["next_step"] = "Apply the qnx8_fix of each porting hint, then call qnx_compile again."
    elif res["ok"]:
        res["next_step"] = "Deploy an artifact with qnx_deploy_and_run."
    return res


@mcp.tool()
def qnx_generate_cmake_toolchain(
    output_path: Annotated[str, Field(min_length=1, description="Target .cmake file or existing directory")],
    arch: Arch = "x86_64",
    overwrite: bool = False,
) -> dict[str, Any]:
    """Write a QNX SDP 8.0 CMake toolchain file for x86_64 (gcc_ntox86_64) or aarch64le (gcc_ntoaarch64le)."""
    return write_cmake_toolchain(Path(output_path), arch=arch, overwrite=overwrite)


@mcp.tool()
def qnx_port_audit(
    repo_dir: Annotated[str, Field(min_length=1, description="Root of the C/C++ project to scan")],
    max_findings: Annotated[int, Field(ge=1, le=5000)] = 500,
) -> dict[str, Any]:
    """Statically scan a C/C++/CMake/Makefile project for Linux-only APIs and QNX 7->8 pitfalls (epoll, eventfd,
    cpu affinity, APS, TCP_CORK, missing -lsocket, ...). Each finding has file:line and the QNX 8.0 fix."""
    root = _existing_dir(repo_dir)
    findings = audit_directory(root)
    return {
        "repo_dir": str(root),
        "finding_count": len(findings),
        "summary": summarize_findings(findings),
        "findings": findings[:max_findings],
        "truncated": len(findings) > max_findings,
    }


@mcp.tool()
def qnx_lookup_porting_rule(
    query: Annotated[str, Field(min_length=1, max_length=500, description="API, header, error text or rule ID")],
    category: Category | None = None,
    limit: Annotated[int, Field(ge=1, le=50)] = 5,
) -> dict[str, Any]:
    """Search the QNX OS 8.0 porting knowledge base (headers, io-sock, scheduling, IPC, signals, build flags)."""
    matches = lookup_rules(query, limit=limit, category=category)
    return {"query": query, "rule_count": len(PORTING_RULES), "match_count": len(matches), "matches": matches}


@mcp.tool()
def qnx_deploy_and_run(
    local_binary: Annotated[str, Field(min_length=1, description="Path to a qcc-built QNX ELF on the host")],
    args: Annotated[list[str] | None, Field(max_length=64)] = None,
    timeout_s: Annotated[int, Field(ge=1, le=300)] = 15,
    background: Annotated[bool, Field(description="Start detached and return its PID (observe with pidin)")] = False,
) -> dict[str, Any]:
    """Verify the binary is a QNX ELF for the target CPU, copy it to the QNX 8.0 target's remote workdir,
    chmod +x, run it with quoted args, and return stdout/stderr/exit code (or PID when background=true)."""
    return deploy_and_run_binary(CFG, Path(local_binary), args=args or [], timeout_s=timeout_s, background=background)


@mcp.tool()
def qnx_inspect_pidin(
    process_filter: Annotated[
        str, Field(max_length=200, description="Case-insensitive substring of the process or thread name")
    ] = "",
    pid: Annotated[int | None, Field(ge=1)] = None,
) -> dict[str, Any]:
    """Run `pidin` on the QNX 8.0 target and return threads as JSON: pid, tid, process name, thread_name,
    priority, policy, state, last_cpu, blocked_on, runmask / inherit_mask (hex) and runmask_cpus, plus a state
    histogram."""
    res = ssh_exec(CFG, f"pidin -F '{PIDIN_FORMAT}'")
    if not res["ok"]:
        return {"ok": False, "stderr": res["stderr"], "returncode": res["returncode"]}
    rows = parse_pidin_output(res["stdout"])
    if process_filter:
        pf = process_filter.lower()
        rows = [r for r in rows if pf in r["name"].lower() or pf in (r["thread_name"] or "").lower()]
    if pid is not None:
        rows = [r for r in rows if r["pid"] == pid]
    return {"ok": True, "count": len(rows), "summary": summarize_threads(rows), "threads": rows}


@mcp.tool()
def qnx_read_slog2(
    tail: Annotated[int, Field(ge=1, le=2000)] = 50,
    buffer_filter: Annotated[str, Field(max_length=200, description="Substring of buffer set or buffer name")] = "",
    min_severity: Severity | None = None,
    contains: Annotated[str, Field(max_length=200, description="Substring the message must contain")] = "",
    keep_unknown_severity: Annotated[
        bool,
        Field(description="Fallback for lines without a severity: keep them under min_severity (default true)"),
    ] = True,
) -> dict[str, Any]:
    """Read `slog2info -S` on the QNX 8.0 target and return structured entries
    (timestamp, buffer_set, pid, buffer, severity, code, message).

    `-S` makes slog2info print each line's severity, so `min_severity` filters on it. A line that still has no
    severity (e.g. a slog2info that ignores -S) is kept and counted in `unknown_severity_count`; with
    keep_unknown_severity=false it is dropped and counted in `dropped_unknown_severity_count`."""
    window = tail if not (buffer_filter or min_severity or contains) else min(20000, tail * 50)
    res = ssh_exec(CFG, f"{SLOG2INFO_CMD} 2>&1 | tail -n {int(window)}", timeout_s=30)
    if not res["ok"]:
        return {"ok": False, "entries": [], "stderr": res["stderr"], "returncode": res["returncode"]}
    entries = parse_slog2info_output(res["stdout"])
    if buffer_filter:
        bf = buffer_filter.lower()
        entries = [
            e for e in entries if e.get("parsed") and (bf in e["buffer_set"].lower() or bf in e["buffer"].lower())
        ]
    if contains:
        entries = [e for e in entries if contains.lower() in (e.get("message") or e.get("raw", "")).lower()]
    dropped_unknown = 0
    if min_severity:
        lvl = SLOG2_SEVERITIES.index(min_severity)
        if not keep_unknown_severity:
            dropped_unknown = sum(1 for e in entries if e.get("severity_level") is None)
        entries = [
            e
            for e in entries
            if (e.get("severity_level") is None and keep_unknown_severity)
            or (e.get("severity_level") is not None and e["severity_level"] <= lvl)
        ]
    entries = entries[-tail:]
    out: dict[str, Any] = {
        "ok": True,
        "count": len(entries),
        "parsed_count": sum(1 for e in entries if e.get("parsed")),
        "entries": entries,
    }
    if min_severity:
        unknown = sum(1 for e in entries if e.get("severity_level") is None)
        out["unknown_severity_count"] = unknown
        if not keep_unknown_severity:
            out["dropped_unknown_severity_count"] = dropped_unknown
        if unknown:
            out["note"] = (
                f"{unknown} entries were printed without a severity; they were kept rather than "
                f"filtered by min_severity={min_severity} (keep_unknown_severity=false drops them)"
            )
    return out


def _trace_script(remote_dir: str, command: str, duration_s: int) -> str:
    d = shlex.quote(remote_dir)
    return f"""D={d}; K="$D/qnxmcp_trace.kev"
mkdir -p "$D" && rm -f "$K"
command -v tracelogger >/dev/null 2>&1 || {{ echo __QNXMCP_ERR__=tracelogger_not_found; exit 3; }}
tracelogger -w -s {duration_s + 1} -f "$K" >"$D/tracelogger.log" 2>&1 &
TL=$!
sleep 1
sh -c {shlex.quote(command)} >"$D/trace_cmd.out" 2>&1
echo __QNXMCP_CMDRC__=$?
i=0; while kill -0 $TL 2>/dev/null && [ $i -lt {duration_s + 10} ]; do sleep 1; i=$((i+1)); done
kill -0 $TL 2>/dev/null && {{ kill -INT $TL; sleep 1; }}
echo __QNXMCP_CMDOUT__
tail -n 100 "$D/trace_cmd.out"
echo __QNXMCP_TLLOG__
tail -n 20 "$D/tracelogger.log"
echo __QNXMCP_KEV__
ls -l "$K"
"""


def _program_name(command: str) -> str | None:
    try:
        toks = shlex.split(command)
    except ValueError:
        toks = command.split()
    return Path(toks[0]).name if toks else None


@mcp.tool()
def qnx_capture_trace(
    command: Annotated[
        str, Field(min_length=1, max_length=4096, description="Shell command to run on the target while tracing")
    ],
    duration_s: Annotated[int, Field(ge=1, le=30)] = 2,
    focus: Annotated[
        str, Field(max_length=200, description="Process-name substring to highlight (default: command's program)")
    ] = "",
) -> dict[str, Any]:
    """Run `command` on the QNX 8.0 target under `tracelogger`, pull the .kev to the host, decode it with
    `traceprinter`, and return a STRUCTURAL scheduling summary: thread-state transition counts, IPC message/pulse
    counts, mutex/condvar blocking; per thread the CPUs, policies and priorities seen plus its runmask
    (ThreadCtl) and SchedSet calls. `advisories` cover the focus process; other processes' go to
    `system_advisories` (info). The .kev is removed from the target afterwards. No timing/benchmark figures."""
    if "\x00" in command:
        raise ValueError("command contains NUL byte")
    remote_kev = f"{CFG.remote_workdir}/qnxmcp_trace.kev"
    run = ssh_exec(CFG, _trace_script(CFG.remote_workdir, command, duration_s), timeout_s=duration_s + 60)
    sections = split_sections(run.get("stdout", ""))
    rc_m = re.search(r"__QNXMCP_CMDRC__=(\d+)", run.get("stdout", ""))
    result: dict[str, Any] = {
        "command": command,
        "duration_s": duration_s,
        "command_exit_code": int(rc_m.group(1)) if rc_m else None,
        "command_output": sections.get("CMDOUT", ""),
        "tracelogger_log": sections.get("TLLOG", ""),
        "remote_kev": remote_kev,
        "license_note": LICENSE_NOTE,
    }
    if "tracelogger_not_found" in run.get("stdout", ""):
        return {
            **result,
            "ok": False,
            "error": "tracelogger is not installed in the target image (add it to the "
            "mkqnximage build or copy it from $QNX_TARGET/x86_64/usr/sbin)",
        }
    if not run["ok"] and not sections.get("KEV"):
        return {**result, "ok": False, "error": run.get("stderr") or "trace capture failed"}

    cache = Path(os.environ.get("QNX_MCP_CACHE", Path.home() / ".cache" / "qnx-mcp")) / "traces"
    cache.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    local_kev = cache / f"trace-{stamp}.kev"
    dl = ssh_download(CFG, remote_kev, local_kev)
    if not dl["ok"]:
        removed = _remove_remote_kev(remote_kev)
        return {
            **result,
            "ok": False,
            "remote_kev_removed": removed,
            "error": f"could not download .kev: {dl['stderr']}",
        }
    result["local_kev"] = str(local_kev)
    result["kev_bytes"] = dl["bytes"]
    try:
        out = _decode_trace(result, local_kev, remote_kev, focus or _program_name(command))
    finally:
        removed = _remove_remote_kev(remote_kev)
    out["remote_kev_removed"] = removed
    return out


def _remove_remote_kev(remote_kev: str) -> bool:
    """The .kev is large and /data on the guest is small: delete it once it has been pulled and decoded."""
    return bool(ssh_exec(CFG, f"rm -f {shlex.quote(remote_kev)}", timeout_s=15).get("ok"))


def _decode_trace(result: dict[str, Any], local_kev: Path, remote_kev: str, focus: str | None) -> dict[str, Any]:
    local_txt = local_kev.with_suffix(".txt")
    tp = run_in_sdp_env(
        CFG, f"traceprinter -f {shlex.quote(str(local_kev))} > {shlex.quote(str(local_txt))}", timeout_s=120
    )
    if tp["ok"] and local_txt.exists():
        text = local_txt.read_text(errors="replace")
        result["decoder"] = "host traceprinter (QNX SDP 8.0)"
    else:  # fall back to traceprinter inside the target image
        remote = ssh_exec(CFG, f"traceprinter -f {shlex.quote(remote_kev)}", timeout_s=120)
        if not remote["ok"]:
            return {
                **result,
                "ok": False,
                "error": "traceprinter failed on host and target: " + (tp["stderr"] or remote["stderr"])[:1000],
            }
        text = remote["stdout"]
        local_txt.write_text(text)
        result["decoder"] = "target traceprinter"
    result["local_traceprinter_output"] = str(local_txt)
    result["summary"] = summarize_traceprinter_text(text, focus=focus)
    result["ok"] = True
    return result


def _qemu_processes(port: int) -> list[dict]:
    procs = []
    for d in Path("/proc").iterdir():
        if not d.name.isdigit():
            continue
        try:
            argv = (d / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        if not argv or b"qemu-system" not in argv[0]:
            continue
        cmd = " ".join(a.decode(errors="replace") for a in argv if a)
        fwd = [int(p) for p in re.findall(r"hostfwd=tcp:[\d.]*:(\d+)-:22", cmd)]
        try:
            cwd = os.readlink(d / "cwd")
        except OSError:
            cwd = None
        procs.append(
            {
                "pid": int(d.name),
                "ssh_forward_ports": fwd,
                "serves_configured_port": port in fwd,
                "cwd": cwd,
                "cmdline": cmd[:400],
            }
        )
    return procs


def _scope_qemu(procs: list[dict]) -> tuple[list[dict], list[int]]:
    """Full detail for the QEMU that forwards the configured SSH port; only the SSH ports of any other VM.

    Other QEMU processes on the host belong to other projects: their command lines and directories are not
    ours to report, but their ports help diagnose a VM that forwards a different port than configured.
    """
    ours = [p for p in procs if p["serves_configured_port"]]
    others = sorted({port for p in procs if not p["serves_configured_port"] for port in p["ssh_forward_ports"]})
    return ours, others


@mcp.tool()
def qnx_qemu_status() -> dict[str, Any]:
    """Health of the QNX 8.0 QEMU target: the QEMU process that forwards the configured SSH port (other VMs on
    the host are reported only as `other_qemu_ssh_ports`), SSH reachability, `uname -a`, /data free space,
    `ifconfig` io-sock interfaces and whether io-sock is running."""
    qemu, other_ports = _scope_qemu(_qemu_processes(CFG.target_port))
    vm_dir = CFG.vm_dir or next((Path(p["cwd"]) for p in qemu if p.get("cwd")), None)
    probe = (
        "echo __QNXMCP_UNAME__; uname -a; "
        "echo __QNXMCP_DF__; df -h /data 2>/dev/null || df /data; "
        "echo __QNXMCP_IFCONFIG__; ifconfig 2>&1; "
        "echo __QNXMCP_IOSOCK__; pidin -F '%a %N' 2>/dev/null | grep -i io-sock | head -n 3"
    )
    res = ssh_exec(CFG, probe, timeout_s=20)
    out: dict[str, Any] = {
        "endpoint": CFG.endpoint,
        "host_qemu_processes": qemu,
        "other_qemu_ssh_ports": other_ports,
        "vm_dir": str(vm_dir) if vm_dir else None,
        "ssh_reachable": res["ok"],
    }
    if not res["ok"]:
        out["ssh_error"] = res["stderr"][-1000:]
        out["hint"] = ssh_auth_hint(CFG, res["stderr"]) or (
            "No QEMU process forwards this port; boot the VM (scripts/bootstrap_qnx_qemu.sh)"
            + (f" or set QNX_SSH_PORT if your VM forwards one of {other_ports}" if other_ports else "")
            if not qemu
            else "QEMU is running but SSH failed: check sshd in the guest and the authorized key."
        )
        return out
    sec = split_sections(res["stdout"])
    ifaces = parse_ifconfig_output(sec.get("IFCONFIG", ""))
    out.update(
        uname=parse_uname(sec.get("UNAME", "")),
        data_filesystem=parse_df_output(sec.get("DF", "")),
        interfaces=ifaces,
        io_sock_running=bool(sec.get("IOSOCK", "").strip()),
        io_sock_process=sec.get("IOSOCK", "").strip().splitlines()[:1],
        network_up=any(i["up"] and i["name"] != "lo0" and i["inet"] for i in ifaces),
    )
    return out


# ============================================================================ resources & prompts


@mcp.resource("qnx://porting-guide", mime_type="text/markdown")
def porting_guide_resource() -> str:
    """The full QNX OS 8.0 Linux-to-QNX porting guide (all knowledge-base rules) as Markdown."""
    return porting_guide_markdown()


@mcp.resource("qnx://toolchain/x86_64", mime_type="text/plain")
def toolchain_x86_64_resource() -> str:
    """Ready-to-use QNX SDP 8.0 CMake toolchain file for x86_64 (gcc_ntox86_64)."""
    return generate_cmake_toolchain("x86_64")


@mcp.resource("qnx://toolchain/aarch64le", mime_type="text/plain")
def toolchain_aarch64le_resource() -> str:
    """Ready-to-use QNX SDP 8.0 CMake toolchain file for aarch64le (gcc_ntoaarch64le)."""
    return generate_cmake_toolchain("aarch64le")


PORT_PROMPT = """You are porting the Linux C/C++ project at `{project_dir}` to QNX OS 8.0 ({arch})
using the qnx-mcp tools.

Follow this loop and do not skip verification:
Use file read/edit tools and qnx-mcp tools directly (avoid shell commands unless strictly needed, and never
write or deploy probe binaries).

1. `qnx_env_check` — confirm `summary.ready` is true (SDP 8.0 on host, QNX 8.0 target reachable).
2. `qnx_port_audit(repo_dir="{project_dir}")` — list every finding with file:line. Group by rule_id.
2b. Before patching, `qnx_compile(project_dir="{project_dir}")` once on the UNMODIFIED project. It is expected
   to fail: note which real qcc/linker `diagnostics[].rule_ids` it reports and how they match the audit.
3. For each rule you are unsure about, call `qnx_lookup_porting_rule` with the API name (it also answers
   "does QNX 8.0 have X?" questions: do not write probe programs or deploy them to the target to find out).
4. Patch the code with QNX 8.0-correct replacements. Keep Linux behaviour behind `#ifdef __linux__`
   and add `#elif defined(__QNX__)` branches. Key QNX 8.0 rules:
   - epoll/eventfd/signalfd/timerfd -> poll()/self-pipe/sigwaitinfo()/timer_create()+SIGEV_PULSE
   - sched_setaffinity/cpu_set_t -> ThreadCtl(_NTO_TCTL_RUNMASK, (void *)(uintptr_t)mask) in the thread
     being pinned (a runmask applies to the calling thread only)
   - Adaptive Partitioning (APS) is REMOVED in QNX 8.0 -> priorities, SCHED_SPORADIC, runmasks
   - sockets need `-lsocket` (io-sock); slog2 needs `-lslog2`; add -D_QNX_SOURCE
   - syslog()/printf diagnostics -> slog2_register + slog2f, link -lslog2 (QNX's native log, read by
     `qnx_read_slog2`)
   - compile with `qcc -Vgcc_nto{arch}`
5. `qnx_compile(project_dir="{project_dir}")` — if it fails, read `diagnostics[].rule_ids` and `porting_hints`,
   fix, and repeat until `ok` is true. Re-run `qnx_port_audit(repo_dir="{project_dir}")` to confirm
   0 error-severity findings remain. Use `artifacts[]` to find the produced QNX ELF.
6. `qnx_deploy_and_run(local_binary=<artifact>{binary_hint})` — check exit code and stdout.
   For long-running programs pass `background=true`.
7. Verify on target: if the program already exited in step 6, start a brief hold run with
   `qnx_deploy_and_run(..., background=true)` (passing its hold flag such as `args=["-H", "5000"]` if
   supported) before calling `qnx_inspect_pidin(process_filter=<program name>)` so live thread names,
   priorities, states, last CPU and runmasks are captured; call `qnx_read_slog2(buffer_filter=<program name>)`
   (or `contains=<program name>`) for its log lines and severities; and call `qnx_capture_trace` on the remote
   binary for a structural scheduling summary of the program's threads (CPUs, policies, runmask calls,
   cpus_after_runmask) — never report timing or performance benchmark figures.
8. Finish with a short report: findings fixed (rule IDs), files changed, compile result, and the live evidence.
"""


@mcp.prompt()
def port_linux_project_to_qnx(project_dir: str, arch: str = "x86_64", binary_name: str = "") -> str:
    """Reusable workflow: audit -> patch -> compile -> deploy -> verify (pidin + slog2) a Linux project on QNX 8.0."""
    if arch not in ("x86_64", "aarch64le"):
        raise ValueError("arch must be x86_64 or aarch64le")
    hint = f", e.g. {project_dir.rstrip('/')}/{binary_name}" if binary_name else ""
    return PORT_PROMPT.format(project_dir=project_dir, arch=arch, binary_hint=hint)


def _run_mcp_stdio() -> None:
    logging.basicConfig(
        stream=sys.stderr,
        level=os.environ.get("QNX_MCP_LOG_LEVEL", "WARNING").upper(),
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )
    log.info("qnx-mcp %s starting (sdp=%s, target=%s)", __version__, CFG.sdp_dir, CFG.endpoint)
    mcp.run()


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else list(argv)
    if not args:
        _run_mcp_stdio()
        return
    from .cli import run_cli

    raise SystemExit(run_cli(args))


if __name__ == "__main__":
    main()
