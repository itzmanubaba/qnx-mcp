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
#: Argument detail lines whose key is not a plain identifier (``rmsg[0]:...``, ``itime->nsec(sec):0``); long
#: keys are printed flush left, so these need not be indented.
_DETAIL_RE = re.compile(r"^\s*[A-Za-z_][\w\-\>\[\]().]*:")
_KV_RE = re.compile(r"(\w+):(\"(?:[^\"\\]|\\.)*\"|\S+)")

# Thread events that are lifecycle markers rather than scheduling states.
_LIFECYCLE = {"CREATE", "DESTROY", "DEAD"}
# States in which a thread is blocked waiting on synchronisation objects.
_SYNC_STATES = {"MUTEX", "CONDVAR", "SEM", "JOIN", "INTR"}
_IPC_STATES = {"SEND", "REPLY", "RECEIVE"}
#: <sched.h> policy numbers as traceprinter prints them (``policy:2``).
_POLICIES = {1: "FIFO", 2: "RR", 3: "OTHER", 4: "SPORADIC"}
#: <sys/neutrino.h>: ThreadCtl(_NTO_TCTL_RUNMASK, (void *)mask) passes the mask itself as the data pointer.
_NTO_TCTL_RUNMASK = 4
_MAX_CALLS_PER_THREAD = 20


def _signed32(v: int | None) -> int | None:
    return v - (1 << 32) if v is not None and v >= 1 << 31 and v < 1 << 32 else v


def _policy_name(v: str | None) -> str | None:
    n = _int(v)
    return _POLICIES.get(n, str(n)) if n is not None else None


@dataclass
class TraceEvent:
    cpu: int
    cls: str
    name: str
    args: dict[str, str] = field(default_factory=dict)


def _kv(text: str) -> dict[str, str]:
    return {k: v.strip('"') for k, v in _KV_RE.findall(text)}


def parse_traceprinter_output(text: str) -> tuple[dict[str, str], list[TraceEvent], int]:
    """Return (header, events, unparsed_line_count).

    Indented lines under an event that are not ``key:value`` arguments (message payloads such as
    ``rmsg[0]:...`` or interrupt details such as ``info->...``) belong to that event and are not counted as
    unparsed; ``detail_line_count`` reports them. Only lines that fit no known shape are "unparsed".
    """
    header, events, unparsed, _ = _parse(text)
    return header, events, unparsed


def _parse(text: str) -> tuple[dict[str, str], list[TraceEvent], int, int]:
    header: dict[str, str] = {}
    events: list[TraceEvent] = []
    unparsed = 0
    detail = 0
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
        if events and (line[:1].isspace() or _DETAIL_RE.match(line)):
            detail += 1
            continue
        unparsed += 1
    return header, events, unparsed, detail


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
        lambda: {
            "states": Counter(),
            "priorities": set(),
            "policies": set(),
            "cpus": set(),
            "kcalls": Counter(),
            "runmask_calls": [],
            "cpus_after_runmask": None,
            "sched_set_calls": [],
            "events": 0,
        }
    )
    kcalls: Counter = Counter()
    comm: Counter = Counter()
    # Kernel-call events carry no pid/tid of the caller: the caller is the thread RUNNING on that CPU.
    running: dict[int, tuple[int, int]] = {}
    pending: dict[int, tuple[str, dict, tuple[int, int]]] = {}

    for e in events:
        pid, tid = _int(e.args.get("pid")), _int(e.args.get("tid"))
        if "name" in e.args and pid is not None:
            if tid is not None and e.cls in ("THREAD", "PROCESS") and "THREAD" in e.name.upper():
                thread_names[(pid, tid)] = e.args["name"]
            elif "PROC" in e.name.upper() or e.cls == "PROCESS":
                proc_names[pid] = e.args["name"]
        if e.cls == "KER_CALL":
            call = e.name.split("/")[0]
            kcalls[call] += 1
            pending.pop(e.cpu, None)
            caller = running.get(e.cpu)
            if caller is not None:
                t = per_thread[caller]
                t["kcalls"][call] += 1
                rec = None
                if call == "THREAD_CTL" and _int(e.args.get("cmd")) == _NTO_TCTL_RUNMASK:
                    mask = _int(e.args.get("data_p", e.args.get("data")))
                    rec = {"mask": hex(mask) if mask is not None else None, "ret": None}
                    target = t["runmask_calls"]
                    t["cpus_after_runmask"] = set()
                elif call == "SCHED_SET":
                    rec = {
                        "policy": _policy_name(e.args.get("policy")),
                        "priority": _int(e.args.get("sched_priority")),
                        "ret": None,
                    }
                    target = t["sched_set_calls"]
                if rec is not None and len(target) < _MAX_CALLS_PER_THREAD:
                    target.append(rec)
                    pending[e.cpu] = (call, rec, caller)
        elif e.cls == "KER_EXIT":
            p = pending.pop(e.cpu, None)
            if p and p[0] == e.name.split("/")[0]:
                ret = _signed32(_int(e.args.get("ret_val")))
                p[1]["ret"] = ret
                if p[0] == "THREAD_CTL":
                    # Inside THREAD_CTL on another CPU, procnto can log THRUNNING on the old CPU before
                    # KER_EXIT + SEND_IPI(RESCHED_PREEMPT) migrates the thread; count CPUs after exit.
                    per_thread[p[2]]["cpus_after_runmask"] = set() if ret == 0 else None
        elif e.cls == "COMM":
            comm[e.name] += 1
        st = _state_of(e)
        if st and pid is not None and tid is not None:
            t = per_thread[(pid, tid)]
            t["events"] += 1
            if st not in _LIFECYCLE:
                state_counts[st] += 1
                t["states"][st] += 1
            if st == "RUNNING":
                running[e.cpu] = (pid, tid)
                t["cpus"].add(e.cpu)
                if t["cpus_after_runmask"] is not None:
                    t["cpus_after_runmask"].add(e.cpu)
            prio = _int(e.args.get("priority"))
            if prio is not None:
                t["priorities"].add(prio)
            pol = _policy_name(e.args.get("policy"))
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
                "policies_seen": sorted(t["policies"]),
                "cpus_seen": sorted(t["cpus"]),
                "runmask_calls": t["runmask_calls"],
                # CPUs the thread was dispatched on after its last runmask call (None: it made none).
                "cpus_after_runmask": sorted(t["cpus_after_runmask"]) if t["cpus_after_runmask"] is not None else None,
                "sched_set_calls": t["sched_set_calls"],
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

    if focus_pids:
        focus_threads = {k: t for k, t in per_thread.items() if k[0] in focus_pids}
        other_threads = {k: t for k, t in per_thread.items() if k[0] not in focus_pids}
        advisories = build_advisories(focus_threads, *_counts(focus_threads), tlabel, len(events), scope="focus")
        system_advisories = [
            {**a, "level": "info"}
            for a in build_advisories(other_threads, *_counts(other_threads), tlabel, len(events), scope="system")
            if a["code"] != "NO_ISSUES"
        ]
        scope = "focus"
    else:
        advisories = build_advisories(per_thread, state_counts, kcalls, tlabel, len(events), scope="system")
        system_advisories = []
        scope = "system"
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
        "advisory_scope": scope,
        "advisories": advisories,
        "system_advisories": system_advisories,
        "license_note": LICENSE_NOTE,
    }


def _counts(threads: dict[tuple[int, int], dict]) -> tuple[Counter, Counter]:
    """State transitions and attributed kernel calls of a subset of threads."""
    states: Counter = Counter()
    calls: Counter = Counter()
    for t in threads.values():
        states.update(t["states"])
        calls.update(t["kcalls"])
    return states, calls


def build_advisories(per_thread, state_counts, kcalls, tlabel, n_events, scope: str = "system") -> list[dict]:
    """Advisories over ``per_thread``: the focus process's threads (scope="focus") or other threads ("system")."""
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

    if any(t["runmask_calls"] or t["sched_set_calls"] for t in per_thread.values()):
        adv.append(
            {
                "level": "info",
                "code": "SCHEDULING_CHANGES",
                "message": "The workload changed scheduling parameters or thread control settings during the trace "
                "(SchedSet/ThreadCtl kernel calls): see threads[].runmask_calls / sched_set_calls, and check "
                "runmask_cpus, priority and last_cpu with qnx_inspect_pidin.",
            }
        )

    if not adv:
        adv.append(
            {
                "level": "info",
                "code": "NO_ISSUES",
                "message": "No mutex blocking or priority-inverted send chains were observed"
                + (" in the focus process." if scope == "focus" else " in this capture."),
            }
        )
    return adv


def summarize_traceprinter_text(text: str, focus: str | None = None) -> dict:
    header, events, unparsed, detail = _parse(text)
    summary = summarize_trace(header, events, focus=focus)
    summary["unparsed_lines"] = unparsed
    summary["detail_lines"] = detail
    return summary
