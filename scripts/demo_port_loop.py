#!/usr/bin/env python3
"""Repeatable closed-loop Linux -> QNX OS 8.0 porting demo, driven entirely through MCP tool calls.

  1. qnx_port_audit      on the untouched Linux code  (epoll, sched_setaffinity, missing -lsocket)
  2. qnx_lookup_porting_rule for each finding
  3. qnx_compile         unported code -> fails on <sys/epoll.h>, hint QNX8-EPOLL-002
  4. patch source (poll(), ThreadCtl(_NTO_TCTL_RUNMASK), slog2) but keep the Linux Makefile
     qnx_compile         -> link fails: undefined socket/slog2 symbols, hints QNX8-SOCK-001 / QNX8-SLOG2-008
  5. patch Makefile (-lsocket -lslog2 -D_QNX_SOURCE)
     qnx_compile         -> clean QNX 8.0 x86_64 ELF
  6. qnx_port_audit      on the ported tree -> no error-severity findings
  7. qnx_deploy_and_run  live on QNX 8.0 QEMU -> "sent=5 received=5 OK"
  8. qnx_deploy_and_run(background) + qnx_inspect_pidin -> ring_main / ring_rx threads, ring_rx at RR 15
     with runmask 0x1 (CPU 0)
  9. qnx_read_slog2      -> ring_server log lines from the target
 10. qnx_capture_trace   -> ring_rx: runmask call 0x1, then ran only on CPU 0, RR priority 15

The work happens in a scratch copy, so samples/ are never modified.

  .venv/bin/python scripts/demo_port_loop.py            # full live loop (needs SDP 8.0 + QEMU)
  .venv/bin/python scripts/demo_port_loop.py --offline  # steps 1, 2 and 6 only (no SDP / target needed)
  .venv/bin/python scripts/demo_port_loop.py --save-fixtures  # also save raw pidin + trace of ring_server
"""

from __future__ import annotations

import argparse
import asyncio
import gzip
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _mcp_harness import REPO, McpHarness, StepFailed, banner

UNPORTED = REPO / "samples" / "linux_port_demo"
PORTED = REPO / "samples" / "linux_port_demo_ported"
LIVE_FIXTURES = REPO / "tests" / "fixtures" / "live"


def save_raw_pidin() -> None:
    """Raw pidin output while ring_server runs, for tests/test_live_fixtures.py."""
    from qnx_mcp.config import load_config
    from qnx_mcp.target_ssh import PIDIN_FORMAT, ssh_exec

    res = ssh_exec(load_config(), f"pidin -F '{PIDIN_FORMAT}'", timeout_s=30)
    if res["ok"]:
        LIVE_FIXTURES.mkdir(parents=True, exist_ok=True)
        (LIVE_FIXTURES / "pidin_ring_server.txt").write_text(res["stdout"])


def rule_ids(res: dict) -> set:
    ids = {h["id"] for h in res.get("porting_hints", [])}
    for d in res.get("diagnostics", []):
        ids.update(d.get("rule_ids", []))
    return ids


async def run(args: argparse.Namespace) -> int:
    work_root = Path(tempfile.mkdtemp(prefix="qnx-mcp-demo-"))
    work = work_root / "ring_server"
    shutil.copytree(UNPORTED, work, ignore=shutil.ignore_patterns("ring_server", "*.o"))
    print(f"scratch workspace: {work}")
    name = "demo_port_loop" + ("_offline" if args.offline else "")
    async with McpHarness(name) as h:
        try:
            banner("1. qnx_port_audit (unported Linux code)")
            audit = await h.call("qnx_port_audit", {"repo_dir": str(work)})
            ids = {f["rule_id"] for f in audit["findings"]}
            for f in audit["findings"]:
                print(f"     {f['file']}:{f['line']:<3} {f['rule_id']:<20} {f['snippet']}")
            h.check("flags <sys/epoll.h> / epoll_create1", "QNX8-EPOLL-002" in ids)
            h.check("flags sched_setaffinity / cpu_set_t", "QNX8-AFFINITY-004" in ids)
            h.check("flags missing -lsocket", "QNX8-SOCK-001" in ids)

            banner("2. qnx_lookup_porting_rule")
            for q in ("epoll_create1", "sched_setaffinity", "undefined reference to `socket'"):
                m = (await h.call("qnx_lookup_porting_rule", {"query": q, "limit": 1}))["matches"]
                h.check(f"rule for {q!r}", bool(m), m[0]["id"] + ": " + m[0]["qnx8_fix"][:90] if m else "")

            if not args.offline:
                banner("3. qnx_compile (unported) -> expected failure")
                c1 = await h.call("qnx_compile", {"project_dir": str(work), "clean_first": True})
                if c1["returncode"] == -1:
                    raise StepFailed("QNX SDP 8.0 not found: " + c1["stderr"])
                h.check("build fails on QNX", not c1["ok"])
                h.check(
                    "diagnostic mapped to QNX8-EPOLL-002",
                    "QNX8-EPOLL-002" in rule_ids(c1),
                    next((d["message"] for d in c1["diagnostics"] if "epoll" in d["message"]), ""),
                )

                banner("4. patch source only -> link errors")
                shutil.copy2(PORTED / "ring_server.c", work / "ring_server.c")
                c2 = await h.call("qnx_compile", {"project_dir": str(work), "clean_first": True})
                ids2 = rule_ids(c2)
                h.check("link fails without QNX libraries", not c2["ok"], ", ".join(sorted(ids2)))
                h.check("undefined socket symbols -> QNX8-SOCK-001 (-lsocket)", "QNX8-SOCK-001" in ids2, soft=True)
                h.check("undefined slog2 symbols -> QNX8-SLOG2-008 (-lslog2)", "QNX8-SLOG2-008" in ids2)

                banner("5. patch Makefile -> clean build")
                shutil.copy2(PORTED / "Makefile", work / "Makefile")
                c3 = await h.call("qnx_compile", {"project_dir": str(work), "clean_first": True})
                h.check("qcc build succeeds", c3["ok"], c3["stderr"][-300:])
                arts = [a for a in c3["artifacts"] if a["qnx_elf"]]
                h.check("QNX ELF artifact", bool(arts), str(c3["artifacts"]))
                binary = arts[0]["path"]
            else:
                shutil.copy2(PORTED / "ring_server.c", work / "ring_server.c")
                shutil.copy2(PORTED / "Makefile", work / "Makefile")

            banner("6. qnx_port_audit (ported)")
            a2 = await h.call("qnx_port_audit", {"repo_dir": str(work)})
            errs = [f for f in a2["findings"] if f["severity"] == "error"]
            h.check("no error-severity findings remain", not errs, f"{a2['finding_count']} findings total")

            if not args.offline:
                banner("7. qnx_deploy_and_run (live on QNX 8.0)")
                r = await h.call("qnx_deploy_and_run", {"local_binary": binary, "args": ["-n", "5", "-i", "50"]})
                h.check("exit code 0", r.get("returncode") == 0, r.get("stderr", "")[:200])
                h.check(
                    "all datagrams round-tripped via io-sock",
                    "sent=5 received=5 OK" in r["stdout"],
                    r["stdout"].strip(),
                )

                banner("8. background run + qnx_inspect_pidin")
                bg = await h.call(
                    "qnx_deploy_and_run",
                    {"local_binary": binary, "background": True, "args": ["-n", "3", "-i", "200", "-H", "5000"]},
                )
                h.check("spawned in background", bg["ok"] and bg["pid"], f"pid={bg.get('pid')}")
                await asyncio.sleep(1.5)
                p = await h.call("qnx_inspect_pidin", {"pid": bg["pid"]})
                if args.save_fixtures:
                    save_raw_pidin()
                for t in p["threads"]:
                    print(
                        f"     pid={t['pid']} tid={t['tid']} {t['thread_name'] or '':<10} prio={t['priority']:<5} "
                        f"{t['state']:<12} cpu={t['last_cpu']} runmask={t['runmask']}"
                    )
                h.check("ring_server threads visible", p["count"] >= 2, str(p["summary"]))
                names = {t["thread_name"]: t for t in p["threads"]}
                h.check("thread names ring_main / ring_rx", {"ring_main", "ring_rx"} <= set(names), str(sorted(names)))
                rx = names.get("ring_rx") or {}
                h.check(
                    "ring_rx at explicit SCHED_RR priority 15",
                    rx.get("priority_num") == 15 and rx.get("policy") == "RR",
                    str(rx.get("priority")),
                )
                h.check(
                    "ring_rx runmask pins it to CPU 0",
                    rx.get("runmask_cpus") == [0],
                    f"runmask={rx.get('runmask')} last_cpu={rx.get('last_cpu')}",
                )

                banner("9. qnx_read_slog2")
                await asyncio.sleep(4)
                lg = await h.call("qnx_read_slog2", {"buffer_filter": "ring_server", "tail": 20})
                msgs = [e.get("message", e.get("raw", "")) for e in lg["entries"]]
                for m in msgs[-6:]:
                    print(f"     {m}")
                h.check("ring_server slog2 entries", lg["count"] > 0)
                h.check("completion logged", any("done sent=" in m for m in msgs), soft=True)
                h.check(
                    "slog2 severities read",
                    all(e.get("severity") for e in lg["entries"] if e.get("parsed")),
                    ", ".join(sorted({str(e.get("severity")) for e in lg["entries"]})),
                )

                banner("10. qnx_capture_trace (structural, no timing)")
                tr = await h.call(
                    "qnx_capture_trace",
                    {"command": f"{r['remote_binary']} -n 5 -i 50", "duration_s": 2, "focus": "ring_server"},
                )
                h.check("trace captured + decoded", tr["ok"], tr.get("error", tr.get("decoder", "")))
                summ = tr["summary"]
                threads = {t["thread_name"]: t for t in summ["threads"] if t["focus"]}
                trx = threads.get("ring_rx") or {}
                print(
                    f"     ring_rx: cpus_seen={trx.get('cpus_seen')} policies_seen={trx.get('policies_seen')} "
                    f"priorities_seen={trx.get('priorities_seen')} runmask_calls={trx.get('runmask_calls')} "
                    f"cpus_after_runmask={trx.get('cpus_after_runmask')}"
                )
                h.check(
                    "ring_rx made the runmask call (0x1, returned 0)",
                    {"mask": "0x1", "ret": 0} in trx.get("runmask_calls", []),
                    str(trx.get("runmask_calls")),
                )
                h.check(
                    "ring_rx ran only on CPU 0 after pinning itself",
                    trx.get("cpus_after_runmask") == [0],
                    f"cpus_after_runmask={trx.get('cpus_after_runmask')} cpus_seen={trx.get('cpus_seen')}",
                )
                h.check(
                    "ring_rx scheduled RR at priority 15",
                    "RR" in trx.get("policies_seen", []) and 15 in trx.get("priorities_seen", []),
                    f"{trx.get('policies_seen')} {trx.get('priorities_seen')}",
                )
                h.check(
                    "advisories scoped to ring_server",
                    summ["advisory_scope"] == "focus" and all(a["level"] == "info" for a in summ["system_advisories"]),
                    ", ".join(a["code"] for a in summ["advisories"]),
                )
                h.check("remote .kev removed", tr.get("remote_kev_removed") is True)
                if args.save_fixtures and tr.get("local_traceprinter_output"):
                    txt = Path(tr["local_traceprinter_output"]).read_bytes()
                    (LIVE_FIXTURES / "traceprinter_ring_server.txt.gz").write_bytes(gzip.compress(txt, mtime=0))
        except StepFailed as exc:
            print(f"\nFAILED: {exc}")
            h.save("-failed")
            return 1
        finally:
            shutil.rmtree(work_root, ignore_errors=True)
        h.save()
    fails = sum(r["status"] == "FAIL" for r in h.results)
    warns = sum(r["status"] == "WARN" for r in h.results)
    print(f"\nport loop: {len(h.results) - fails - warns} passed, {warns} warnings, {fails} failed")
    return 1 if fails else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--offline", action="store_true", help="audit/lookup steps only; no SDP or target required")
    ap.add_argument(
        "--save-fixtures", action="store_true", help="save raw ring_server pidin/trace to tests/fixtures/live"
    )
    sys.exit(asyncio.run(run(ap.parse_args())))
