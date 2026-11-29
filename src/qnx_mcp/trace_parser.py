"""Structural analysis of QNX OS 8.0 kernel traces (``tracelogger`` -> ``.kev`` -> ``traceprinter``).

LICENSE NOTE: The QNX non-commercial license prohibits publishing comparative
performance benchmarks. This module therefore reports **structure only**: which
threads existed, which scheduling states they passed through, how many IPC /
synchronisation operations occurred, and qualitative advisories (mutex blocking,
priority-inheritance boosts, priority-inverted send chains).  It deliberately
computes no durations, latencies, throughput or rates.

The traceprinter text format parsed here looks like::

     -- HEADER FILE INFORMATION --
           TRACE_SYSNAME:: QNX
       TRACE_SYS_RELEASE:: 8.0.0
     -- KERNEL EVENTS --
    t:0x4f5a7170 CPU:00 THREAD  :THREADY       pid:1 tid:1 priority:0 policy:1
    t:0x4f5a8b12 CPU:01 KER_CALL:MSG_SENDV/11 coid:0x40000000 ...
    t:0x4f5a4c8d CPU:00 PROCESS :PROCCREATE_NAME
                          ppid:0
                           pid:1
                          name:proc/boot/procnto-smp-instr

Unknown lines are counted and ignored, so the parser tolerates format drift.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field

LICENSE_NOTE = (
    "Structural summary only: no timing, latency or throughput figures are computed or reported "
    "(QNX non-commercial license: no comparative performance benchmarks)."
)

_HEADER_RE = re.compile(r"^\s*(TRACE_[A-Z0-9_]+)::\s*(.*?)\s*$")
_EVENT_RE = re.compile(r"^t:(?P<t>\S+)\s+CPU:\s*(?P<cpu>\d+)\s+(?P<cls>[A-Z_]+)\s*:\s*(?P<ev>\S+)\s*(?P<rest>.*)$")
_CONT_RE = re.compile(r"^\s+(?P<k>[A-Za-z_]\w*):(?P<v>.*)$")
_KV_RE = re.compile(r"(\w+):(\"(?:[^\"\\]|\\.)*\"|\S+)")

# Thread events that are lifecycle markers rather than scheduling states.
_LIFECYCLE = {"CREATE", "DESTROY", "DEAD"}
# States in which a thread is blocked waiting on synchronisation objects.
_SYNC_STATES = {"MUTEX", "CONDVAR", "SEM", "JOIN", "INTR"}
_IPC_STATES = {"SEND", "REPLY", "RECEIVE"}


@dataclass
class TraceEvent:
    cpu: int
    cls: str
    name: str
    args: dict[str, str] = field(default_factory=dict)


def _kv(text: str) -> dict[str, str]:
    return {k: v.strip('"') for k, v in _KV_RE.findall(text)}


def parse_traceprinter_output(text: str) -> tuple[dict[str, str], list[TraceEvent], int]:
    """Return (header, events, unparsed_line_count)."""
    header: dict[str, str] = {}
    events: list[TraceEvent] = []
    unparsed = 0
    for line in text.splitlines():
        if (
            not line.strip()
            or line.strip().startswith("--")
            or line.startswith("TRACEPRINTER")
            or line.startswith("TRACEPARSER")
        ):
            continue
        hm = _HEADER_RE.match(line)
        if hm:
            header[hm.group(1)] = hm.group(2)
            continue
        em = _EVENT_RE.match(line)
        if em:
            events.append(TraceEvent(int(em.group("cpu")), em.group("cls"), em.group("ev"), _kv(em.group("rest"))))
            continue
        cm = _CONT_RE.match(line)
        if cm and events:
            events[-1].args[cm.group("k")] = cm.group("v").strip().strip('"')
            continue
        unparsed += 1
    return header, events, unparsed


def _int(v: str | None) -> int | None:
    if v is None:
        return None
    try:
        return int(v, 0)
    except ValueError:
        m = re.match(r"\d+", v)
        return int(m.group(0)) if m else None


def _state_of(ev: TraceEvent) -> str | None:
    if ev.cls not in ("THREAD", "VTHREAD"):
        return None
    name = ev.name.upper()
    return name[2:] if name.startswith("TH") else name


def summarize_trace(
    header: dict[str, str],
    events: Iterable[TraceEvent],
    focus: str | None = None,
    max_threads: int = 25,
) -> dict:
    """Build the structural summary + advisories from parsed events."""
    events = list(events)
    classes: Counter = Counter(e.cls for e in events)
    cpus = sorted({e.cpu for e in events})
    proc_names: dict[int, str] = {}
    thread_names: dict[tuple[int, int], str] = {}
    state_counts: Counter = Counter()
    per_thread: dict[tuple[int, int], dict] = defaultdict(
        lambda: {"states": Counter(), "priorities": set(), "policies": set(), "events": 0}
    )
    kcalls: Counter = Counter()
    comm: Counter = Counter()

    for e in events:
        pid, tid = _int(e.args.get("pid")), _int(e.args.get("tid"))
        if "name" in e.args and pid is not None:
            if tid is not None and e.cls in ("THREAD", "PROCESS") and "THREAD" in e.name.upper():
                thread_names[(pid, tid)] = e.args["name"]
            elif "PROC" in e.name.upper() or e.cls == "PROCESS":
                proc_names[pid] = e.args["name"]
        if e.cls == "KER_CALL":
            kcalls[e.name.split("/")[0]] += 1
        elif e.cls == "COMM":
            comm[e.name] += 1
        st = _state_of(e)
        if st and pid is not None and tid is not None:
            t = per_thread[(pid, tid)]
            t["events"] += 1
            if st not in _LIFECYCLE:
                state_counts[st] += 1
                t["states"][st] += 1
            prio = _int(e.args.get("priority"))
            if prio is not None:
                t["priorities"].add(prio)
            pol = e.args.get("policy")
            if pol is not None:
                t["policies"].add(pol)

    def pname(pid: int) -> str:
        return proc_names.get(pid, f"pid {pid}")

    def tlabel(key: tuple[int, int]) -> str:
        nm = thread_names.get(key)
        return f"{pname(key[0])} tid {key[1]}" + (f" ({nm})" if nm else "")

    focus_l = (focus or "").lower()
    focus_pids = sorted({p for p, n in proc_names.items() if focus_l and focus_l in n.lower()})

    threads_out = []
    order = sorted(per_thread.items(), key=lambda kv: (kv[0][0] not in focus_pids, -kv[1]["events"]))
    for (pid, tid), t in order[:max_threads]:
        threads_out.append(
            {
                "pid": pid,
                "tid": tid,
                "process": pname(pid),
                "thread_name": thread_names.get((pid, tid)),
                "states": dict(t["states"].most_common()),
                "priorities_seen": sorted(t["priorities"]),
                "focus": pid in focus_pids,
            }
        )

    msg_calls = {k: v for k, v in kcalls.items() if k.startswith("MSG_")}
    sync_calls = {k: v for k, v in kcalls.items() if k.startswith("SYNC_")}
    ipc = {
        "message_kernel_calls": dict(sorted(msg_calls.items())),
        "comm_events": dict(sorted(comm.items())),
        "sends": sum(v for k, v in msg_calls.items() if "SEND" in k and "PULSE" not in k),
        "receives": sum(v for k, v in msg_calls.items() if "RECEIVE" in k),
        "replies": sum(v for k, v in msg_calls.items() if "REPLY" in k),
        "pulses": sum(v for k, v in msg_calls.items() if "PULSE" in k)
        + sum(v for k, v in comm.items() if "PULSE" in k),
    }
    mutex_blocked = [(k, t["states"]["MUTEX"]) for k, t in per_thread.items() if t["states"].get("MUTEX")]
    mutex_blocked.sort(key=lambda x: -x[1])
    sync = {
        "sync_kernel_calls": dict(sorted(sync_calls.items())),
        "mutex_block_transitions": state_counts.get("MUTEX", 0),
        "condvar_wait_transitions": state_counts.get("CONDVAR", 0),
        "semaphore_wait_transitions": state_counts.get("SEM", 0),
        "threads_blocked_on_mutex": [{"thread": tlabel(k), "count": c} for k, c in mutex_blocked[:10]],
    }

    advisories = build_advisories(per_thread, state_counts, kcalls, tlabel, len(events))
    return {
        "header": {
            k.replace("TRACE_", "").lower(): v
            for k, v in header.items()
            if k
            in (
                "TRACE_SYSNAME",
                "TRACE_SYS_RELEASE",
                "TRACE_MACHINE",
                "TRACE_CPU_NUM",
                "TRACE_NODENAME",
                "TRACE_VER_MAJOR",
                "TRACE_VER_MINOR",
                "TRACE_TRACELOGGER_ARGS",
            )
        },
        "event_count": len(events),
        "event_classes": dict(classes.most_common()),
        "cpus_seen": cpus,
        "process_count": len(proc_names) or len({k[0] for k in per_thread}),
        "thread_count": len(per_thread),
        "focus_pids": focus_pids,
        "thread_state_transitions": dict(state_counts.most_common()),
        "threads": threads_out,
        "ipc": ipc,
        "synchronization": sync,
        "advisories": advisories,
        "license_note": LICENSE_NOTE,
    }


def build_advisories(per_thread, state_counts, kcalls, tlabel, n_events) -> list[dict]:
    adv: list[dict] = []
    if n_events == 0:
        adv.append(
            {
                "level": "warning",
                "code": "NO_EVENTS",
                "message": "No kernel events were parsed. Check that tracelogger ran on the target, that the .kev file "
                "was transferred intact, and that host traceprinter matches the target's QNX 8.0 release.",
            }
        )
        return adv

    mutex_threads = [(k, t) for k, t in per_thread.items() if t["states"].get("MUTEX")]
    if mutex_threads:
        names = ", ".join(tlabel(k) for k, _ in sorted(mutex_threads, key=lambda kt: -kt[1]["states"]["MUTEX"])[:5])
        adv.append(
            {
                "level": "warning",
                "code": "MUTEX_CONTENTION",
                "message": f"{state_counts['MUTEX']} transitions into the MUTEX-blocked state across "
                f"{len(mutex_threads)} thread(s): {names}. QNX mutexes are priority-inheriting by default; "
                "keep critical sections short and do not set PTHREAD_PRIO_NONE on mutexes shared between "
                "priority levels (rule QNX8-PIMUTEX-030).",
                "rule_id": "QNX8-PIMUTEX-030",
            }
        )
        # A thread observed at several priorities while others block on mutexes is consistent with a PI boost.
        boosted = [(k, t) for k, t in per_thread.items() if len(t["priorities"]) > 1 and k not in dict(mutex_threads)]
        if boosted:
            details = "; ".join(f"{tlabel(k)} ran at priorities {sorted(t['priorities'])}" for k, t in boosted[:5])
            adv.append(
                {
                    "level": "info",
                    "code": "PRIORITY_INHERITANCE_BOOST",
                    "message": "Threads changed priority while other threads were mutex-blocked, which is consistent "
                    f"with priority-inheritance boosts of a mutex owner: {details}.",
                }
            )

    # Priority inversion risk in message passing: a higher-priority client SEND/REPLY-blocked.
    hp_blocked = [
        (k, t)
        for k, t in per_thread.items()
        if (t["states"].get("SEND") or t["states"].get("REPLY")) and t["priorities"] and max(t["priorities"]) >= 50
    ]
    if hp_blocked:
        adv.append(
            {
                "level": "info",
                "code": "HIGH_PRIORITY_CLIENT_BLOCKED",
                "message": "High-priority thread(s) became SEND/REPLY-blocked on a server: "
                + ", ".join(tlabel(k) for k, _ in hp_blocked[:5])
                + ". QNX servers inherit the client's priority on MsgReceive(); make sure the server is not "
                "itself blocked on lower-priority work and consider a thread pool for concurrent clients.",
            }
        )

    condvar = state_counts.get("CONDVAR", 0)
    if condvar and condvar >= 10 * max(1, state_counts.get("MUTEX", 0)):
        adv.append(
            {
                "level": "info",
                "code": "CONDVAR_HEAVY",
                "message": f"{condvar} CONDVAR waits observed. Producer/consumer hand-offs on QNX can often "
                "be replaced by "
                "pulses (MsgSendPulse/MsgReceivePulse) or message passing, which carry priority information.",
            }
        )

    if any(k.startswith("SCHED_") or k.startswith("THREAD_CTL") for k in kcalls):
        adv.append(
            {
                "level": "info",
                "code": "SCHEDULING_CHANGES",
                "message": "The workload changed scheduling parameters or thread control settings during the trace "
                "(SchedSet/ThreadCtl kernel calls); verify runmasks and priorities with qnx_inspect_pidin.",
            }
        )

    if not adv:
        adv.append(
            {
                "level": "info",
                "code": "NO_ISSUES",
                "message": "No mutex blocking or priority-inverted send chains were observed in this capture.",
            }
        )
    return adv


def summarize_traceprinter_text(text: str, focus: str | None = None) -> dict:
    header, events, unparsed = parse_traceprinter_output(text)
    summary = summarize_trace(header, events, focus=focus)
    summary["unparsed_lines"] = unparsed
    return summary
