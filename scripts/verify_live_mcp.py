#!/usr/bin/env python3
"""Live end-to-end verification of qnx-mcp against a real QNX OS 8.0 target.

Spawns the MCP server over stdio with the official MCP client SDK and asserts real
QNX 8.0 output at every step:

  qnx_env_check -> qnx_qemu_status -> qnx_compile(samples/hello_rt) -> qnx_deploy_and_run(hello_rt)
  -> qnx_inspect_pidin -> qnx_read_slog2 -> qnx_capture_trace

Usage:
  source ~/qnx800/qnxsdp-env.sh            # optional, the server sources it itself
  QNX_SSH_PORT=2222 .venv/bin/python scripts/verify_live_mcp.py [--save-fixtures]

Exit codes: 0 all steps passed, 1 a step failed, 2 environment not ready (no SDP / no target).
"""

from __future__ import annotations

import argparse
import asyncio
import gzip
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _mcp_harness import REPO, McpHarness, StepFailed, banner

HELLO_DIR = REPO / "samples" / "hello_rt"
LIVE_FIXTURES = REPO / "tests" / "fixtures" / "live"


def save_raw_fixtures(trace_txt: str | None) -> None:
    """Store raw target output so tests/test_live_fixtures.py can regression-test the parsers."""
    from qnx_mcp.config import load_config
    from qnx_mcp.target_ssh import PIDIN_FORMAT, SLOG2INFO_CMD, ssh_exec

    cfg = load_config()
    LIVE_FIXTURES.mkdir(parents=True, exist_ok=True)
    for name, cmd in {
        "uname.txt": "uname -a",
        "pidin.txt": f"pidin -F '{PIDIN_FORMAT}'",
        # Long enough to include the guest's few ERROR lines, so min_severity is tested on real severities.
        "slog2info.txt": f"{SLOG2INFO_CMD} | tail -n 2000",
        "ifconfig.txt": "ifconfig",
    }.items():
        res = ssh_exec(cfg, cmd, timeout_s=30)
        if res["ok"]:
            (LIVE_FIXTURES / name).write_text(res["stdout"])
    if trace_txt:
        (LIVE_FIXTURES / "traceprinter.txt.gz").write_bytes(gzip.compress(trace_txt.encode(), mtime=0))
        (LIVE_FIXTURES / "traceprinter.txt").unlink(missing_ok=True)
    print(f"raw fixtures saved to {LIVE_FIXTURES.relative_to(REPO)}")


async def main(args: argparse.Namespace) -> int:
    async with McpHarness("verify_live_mcp") as h:
        try:
            banner("0. MCP surface")
            surface = await h.list_surface()
            h.check("10 tools registered", len(surface["tools"]) == 10, ", ".join(surface["tools"]))
            h.check(
                "resources + prompt",
                "qnx://toolchain/x86_64" in surface["resources"] and "port_linux_project_to_qnx" in surface["prompts"],
            )

            banner("1. qnx_env_check")
            env = await h.call("qnx_env_check")
            s = env["summary"]
            if not (s["host_sdp_ok"] and s["target_ok"]):
                h.check(
                    "host SDP 8.0 toolchain", s["host_sdp_ok"], env["host_toolchain"].get("stderr", "")[:200], soft=True
                )
                h.check("target reachable over SSH", s["target_ok"], env["target"]["stderr"][:200], soft=True)
                print(
                    f"\nEnvironment not ready: {env['target']['hint']}"
                    if s["host_sdp_ok"] and env["target"].get("hint")
                    else "\nEnvironment not ready: install QNX SDP 8.0 and boot the QNX 8.0 QEMU VM "
                    "(scripts/bootstrap_qnx_qemu.sh), then re-run."
                )
                h.save("-not-ready")
                return 2
            h.check("host SDP 8.0 toolchain", True, env["host_toolchain"]["tools"].get("qcc") or "")
            h.check(
                "qcc offers gcc_ntox86_64",
                "gcc_ntox86_64" in env["host_toolchain"]["qcc_targets"],
                ", ".join(env["host_toolchain"]["qcc_targets"]),
            )
            h.check("target is QNX 8.0", s["target_is_qnx8"], env["target"]["uname"]["raw"])

            banner("2. qnx_qemu_status")
            st = await h.call("qnx_qemu_status")
            h.check("SSH reachable", st["ssh_reachable"])
            h.check("uname reports QNX 8.x", st["uname"]["is_qnx8"], st["uname"]["release"])
            h.check("io-sock running", st["io_sock_running"], str(st.get("io_sock_process")), soft=True)
            h.check(
                "non-loopback interface up",
                st["network_up"],
                ", ".join(f"{i['name']}={[a['addr'] for a in i['inet']]}" for i in st["interfaces"]),
                soft=True,
            )
            h.check("/data filesystem visible", bool(st["data_filesystem"]), str(st["data_filesystem"][:1]), soft=True)
            h.check(
                "only the configured VM is described",
                all(p["serves_configured_port"] for p in st["host_qemu_processes"]) and bool(st["vm_dir"]),
                f"vm_dir={st['vm_dir']}, other VMs: {len(st['other_qemu_ssh_ports'])} port(s), no details",
            )

            banner("3. qnx_compile samples/hello_rt")
            comp = await h.call("qnx_compile", {"project_dir": str(HELLO_DIR), "clean_first": True})
            h.check("qcc build succeeded", comp["ok"], comp["stderr"][-400:])
            arts = [a for a in comp["artifacts"] if a["qnx_elf"]]
            h.check("QNX x86_64 ELF produced", bool(arts), str(comp["artifacts"]))
            binary = arts[0]["path"]

            banner("4. qnx_deploy_and_run hello_rt")
            run = await h.call("qnx_deploy_and_run", {"local_binary": binary})
            h.check("exit code 0", run.get("returncode") == 0, run.get("stderr", "")[:300])
            h.check(
                "pulse round-trip printed",
                "QNX 8.0 smoke OK" in run["stdout"] and "pulse_val=0x2026" in run["stdout"],
                run["stdout"].strip(),
            )

            banner("5. qnx_inspect_pidin")
            pid = await h.call("qnx_inspect_pidin", {"process_filter": "procnto"})
            h.check("procnto threads parsed", pid["ok"] and pid["count"] > 0, str(pid.get("summary")))
            allp = await h.call("qnx_inspect_pidin")
            h.check(
                "full thread table parsed",
                allp["count"] > 10,
                f"{allp['summary']['process_count']} processes / {allp['count']} threads",
            )
            named = [t for t in allp["threads"] if t["thread_name"]]
            h.check(
                "thread names, last CPU and runmasks parsed",
                bool(named) and all(t["runmask"] for t in allp["threads"]),
                ", ".join(f"{t['name']}/{t['thread_name']} cpu={t['last_cpu']} rmsk={t['runmask']}" for t in named[:3]),
            )

            banner("6. qnx_read_slog2")
            log = await h.call("qnx_read_slog2", {"contains": "hello_rt pulse verified", "tail": 5})
            h.check(
                "hello_rt slog2 entry found",
                log["count"] >= 1,
                (log["entries"][-1].get("message") or log["entries"][-1].get("raw")) if log["entries"] else "none",
            )
            if log["entries"]:
                h.check(
                    "slog2 entry structurally parsed", log["entries"][-1]["parsed"], str(log["entries"][-1]), soft=True
                )
                h.check(
                    "slog2 severity read (slog2info -S)",
                    log["entries"][-1].get("severity") == "INFO",
                    str(log["entries"][-1].get("severity")),
                )
            errs = await h.call("qnx_read_slog2", {"min_severity": "ERROR", "tail": 200})
            h.check(
                "min_severity=ERROR filters on real severities",
                errs["unknown_severity_count"] == 0
                and all(e["severity"] in ("SHUTDOWN", "CRITICAL", "ERROR") for e in errs["entries"]),
                f"{errs['count']} entries at ERROR or worse",
            )

            banner("7. qnx_capture_trace")
            remote_bin = run["remote_binary"]
            tr = await h.call("qnx_capture_trace", {"command": remote_bin, "duration_s": 2})
            h.check("trace captured + decoded", tr["ok"], tr.get("error", tr.get("decoder", "")))
            summ = tr["summary"]
            h.check(
                "kernel events parsed",
                summ["event_count"] > 0,
                f"{summ['event_count']} events, classes={list(summ['event_classes'])[:6]}",
            )
            h.check(
                "trace header says QNX 8.x",
                str(summ["header"].get("sys_release", "")).startswith("8."),
                str(summ["header"]),
                soft=True,
            )
            h.check("hello_rt visible in trace", bool(summ["focus_pids"]), str(summ["focus_pids"]), soft=True)
            h.check("remote .kev removed after decoding", tr.get("remote_kev_removed") is True)
            h.check("no unparsed trace lines to speak of", summ["unparsed_lines"] <= 10, str(summ["unparsed_lines"]))
            h.check(
                "structural advisories returned",
                bool(summ["advisories"]),
                ", ".join(a["code"] for a in summ["advisories"]),
            )

            if args.save_fixtures:
                txt = Path(tr["local_traceprinter_output"]).read_text() if tr.get("local_traceprinter_output") else None
                save_raw_fixtures(txt)
        except StepFailed as exc:
            print(f"\nFAILED: {exc}")
            h.save("-failed")
            return 1
        h.save()
    fails = [r for r in h.results if r["status"] == "FAIL"]
    warns = [r for r in h.results if r["status"] == "WARN"]
    print(
        f"\nlive verification: {len(h.results) - len(fails) - len(warns)} passed, "
        f"{len(warns)} warnings, {len(fails)} failed"
    )
    return 1 if fails else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--save-fixtures", action="store_true", help="save raw target output to tests/fixtures/live/")
    sys.exit(asyncio.run(main(ap.parse_args())))
