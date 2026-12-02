import gzip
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


def _ring_server_trace():
    """Real traceprinter output of samples/linux_port_demo_ported on the reference QNX 8.0 guest."""
    return gzip.decompress((FIXTURES / "live" / "traceprinter_ring_server.txt.gz").read_bytes()).decode()


def test_kernel_calls_are_attributed_to_the_thread_running_on_that_cpu():
    """ThreadCtl/SchedSet events carry no caller pid/tid; the summary once could not show who pinned itself."""
    s = summarize_traceprinter_text(_ring_server_trace(), focus="ring_server")
    threads = {t["thread_name"]: t for t in s["threads"] if t["focus"]}
    rx = threads["ring_rx"]
    assert rx["runmask_calls"] == [{"mask": "0x1", "ret": 0}]
    assert rx["cpus_after_runmask"] == [0]
    assert set(rx["cpus_seen"]) <= {0, 1} and 0 in rx["cpus_seen"]
    assert rx["policies_seen"] == ["RR"] and 15 in rx["priorities_seen"]
    main = threads["ring_main"]
    assert main["runmask_calls"] == [] and main["cpus_after_runmask"] is None


def test_advisories_cover_the_focus_process_and_system_ones_are_info():
    s = summarize_traceprinter_text(_ring_server_trace(), focus="ring_server")
    assert s["advisory_scope"] == "focus"
    assert {a["code"] for a in s["advisories"]} == {"SCHEDULING_CHANGES"}  # ring_rx's runmask call
    assert s["system_advisories"] and all(a["level"] == "info" for a in s["system_advisories"])
    unfocused = summarize_traceprinter_text(_ring_server_trace())
    assert unfocused["advisory_scope"] == "system" and unfocused["system_advisories"] == []


def test_payload_and_detail_lines_are_not_unparsed():
    """A healthy capture once reported thousands of 'unparsed' lines: they were message payloads and details."""
    s = summarize_traceprinter_text(_ring_server_trace(), focus="ring_server")
    assert s["unparsed_lines"] <= 5 and s["detail_lines"] > 1000


def test_cpus_after_runmask_starts_after_ker_exit_when_migrating_cpus():
    """When a thread calls ThreadCtl(_NTO_TCTL_RUNMASK) on CPU 1, procnto can log THRUNNING on CPU 1
    before KER_EXIT + SEND_IPI migrates it to CPU 0; cpus_after_runmask must only count CPUs after KER_EXIT."""
    trace = """\
 -- KERNEL EVENTS --
t:0x1000 CPU:00 PROCESS :PROCCREATE_NAME
                       pid:500
                      name:data/qnx-mcp/ring_server
t:0x1001 CPU:01 PROCESS :PROCTHREAD_NAME
                       pid:500
                       tid:2
                      name:ring_rx
t:0x1002 CPU:01 THREAD  :THRUNNING     pid:500 tid:2 priority:15 policy:2
t:0x1003 CPU:01 KER_CALL:THREAD_CTL/52
                       cmd:0x00000004
                    data_p:0x0000000000000001
t:0x1004 CPU:01 THREAD  :THREADY       pid:500 tid:2 priority:15 policy:2
t:0x1005 CPU:01 THREAD  :THRUNNING     pid:500 tid:2 priority:15 policy:2
t:0x1006 CPU:01 KER_EXIT:THREAD_CTL/52 ret_val:0x00000000 empty:0x00000000
t:0x1007 CPU:01 THREAD  :THREADY       pid:500 tid:2 priority:15 policy:2
t:0x1008 CPU:00 THREAD  :THRUNNING     pid:500 tid:2 priority:15 policy:2
"""
    s = summarize_traceprinter_text(trace, focus="ring_server")
    rx = next(t for t in s["threads"] if t["thread_name"] == "ring_rx")
    assert rx["cpus_seen"] == [0, 1]
    assert rx["runmask_calls"] == [{"mask": "0x1", "ret": 0}]
    assert rx["cpus_after_runmask"] == [0]

    failed = trace.replace("ret_val:0x00000000", "ret_val:0xffffffff")
    sf = summarize_traceprinter_text(failed, focus="ring_server")
    rxf = next(t for t in sf["threads"] if t["thread_name"] == "ring_rx")
    assert rxf["runmask_calls"] == [{"mask": "0x1", "ret": -1}]
    assert rxf["cpus_after_runmask"] is None
