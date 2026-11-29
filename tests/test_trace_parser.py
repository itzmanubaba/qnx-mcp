import re

from conftest import FIXTURES

from qnx_mcp.trace_parser import LICENSE_NOTE, parse_traceprinter_output, summarize_traceprinter_text

TEXT = (FIXTURES / "traceprinter_sample.txt").read_text()


def test_header_and_events_parsed():
    header, events, unparsed = parse_traceprinter_output(TEXT)
    assert header["TRACE_SYSNAME"] == "QNX" and header["TRACE_SYS_RELEASE"] == "8.0.0"
    assert unparsed == 1
    first = events[0]
    assert (first.cls, first.name, first.args["name"]) == ("PROCESS", "PROCCREATE_NAME", "proc/boot/procnto-smp-instr")


def test_structural_summary_counts():
    s = summarize_traceprinter_text(TEXT, focus="ring_server")
    assert s["header"]["sys_release"] == "8.0.0"
    assert s["cpus_seen"] == [0, 1]
    assert s["focus_pids"] == [4100]
    st = s["thread_state_transitions"]
    assert st["MUTEX"] == 2 and st["RECEIVE"] == 1 and st["SEND"] == 1 and "CREATE" not in st
    assert s["ipc"]["sends"] == 1 and s["ipc"]["receives"] == 1 and s["ipc"]["replies"] == 1
    assert s["ipc"]["pulses"] == 3  # 1 kernel call + SND_PULSE + REC_PULSE
    assert s["synchronization"]["sync_kernel_calls"] == {"SYNC_MUTEX_LOCK": 1, "SYNC_MUTEX_UNLOCK": 1}
    rx = next(t for t in s["threads"] if t["tid"] == 2)
    assert rx["thread_name"] == "ring_rx" and rx["priorities_seen"] == [15, 60] and rx["focus"]


def test_advisories_detect_mutex_and_priority_inheritance():
    codes = {a["code"] for a in summarize_traceprinter_text(TEXT)["advisories"]}
    assert {
        "MUTEX_CONTENTION",
        "PRIORITY_INHERITANCE_BOOST",
        "HIGH_PRIORITY_CLIENT_BLOCKED",
        "SCHEDULING_CHANGES",
    } <= codes


def test_summary_contains_no_timing_or_benchmark_figures():
    s = summarize_traceprinter_text(TEXT)
    flat = repr(s).lower()
    for word in ("latency", "duration_us", "throughput", "per_second", "usec", "nsec", "benchmark_result"):
        assert word not in flat.replace(LICENSE_NOTE.lower(), "")
    assert not re.search(r"\b\d+(\.\d+)?\s*(us|ms|ns)\b", flat.replace(LICENSE_NOTE.lower(), ""))
    assert s["license_note"] == LICENSE_NOTE


def test_empty_trace_yields_warning_advisory():
    s = summarize_traceprinter_text("")
    assert s["event_count"] == 0 and s["advisories"][0]["code"] == "NO_EVENTS"
