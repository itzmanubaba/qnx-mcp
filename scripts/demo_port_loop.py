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
  8. qnx_deploy_and_run(background) + qnx_inspect_pidin -> ring_main / ring_rx threads, RR priority 15
  9. qnx_read_slog2      -> ring_server log lines from the target

The work happens in a scratch copy, so samples/ are never modified.

  .venv/bin/python scripts/demo_port_loop.py            # full live loop (needs SDP 8.0 + QEMU)
  .venv/bin/python scripts/demo_port_loop.py --offline  # steps 1, 2 and 6 only (no SDP / target needed)
"""

from __future__ import annotations

import argparse
import asyncio
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _mcp_harness import REPO, McpHarness, StepFailed, banner

UNPORTED = REPO / "samples" / "linux_port_demo"
PORTED = REPO / "samples" / "linux_port_demo_ported"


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
                for t in p["threads"]:
                    print(
                        f"     pid={t['pid']} tid={t['tid']} prio={t['priority']:<5} {t['state']:<10} {t['blocked_on']}"
                    )
                h.check("ring_server threads visible", p["count"] >= 2, str(p["summary"]))
                h.check(
                    "receiver at explicit SCHED_RR priority 15",
                    any(t["priority_num"] == 15 and t["policy"] == "RR" for t in p["threads"]),
                    soft=True,
                )

                banner("9. qnx_read_slog2")
                await asyncio.sleep(4)
                lg = await h.call("qnx_read_slog2", {"buffer_filter": "ring_server", "tail": 20})
                msgs = [e.get("message", e.get("raw", "")) for e in lg["entries"]]
                for m in msgs[-6:]:
                    print(f"     {m}")
                h.check("ring_server slog2 entries", lg["count"] > 0)
                h.check("completion logged", any("done sent=" in m for m in msgs), soft=True)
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
    sys.exit(asyncio.run(run(ap.parse_args())))
