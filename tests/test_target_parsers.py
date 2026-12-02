from conftest import FIXTURES

from qnx_mcp.target_ssh import (
    parse_df_output,
    parse_ifconfig_output,
    parse_pidin_output,
    parse_slog2info_output,
    parse_uname,
    split_sections,
)


def test_slog2info_parses_timestamp_buffer_severity_code_message():
    entries = parse_slog2info_output((FIXTURES / "slog2info_sample.txt").read_text())
    parsed = [e for e in entries if e["parsed"]]
    assert len(parsed) == 5
    hello = parsed[2]
    assert hello["timestamp"] == "Jan 01 00:12:01.500"
    assert (hello["buffer_set"], hello["pid"], hello["buffer"]) == ("qnx_mcp_hello", 4100109, "smoke")
    assert hello["code"] == 1 and hello["severity"] is None
    assert hello["message"].startswith("hello_rt pulse verified")
    err = parsed[3]
    assert (err["severity"], err["severity_level"], err["code"]) == ("ERROR", 2, 13)


def test_slog2info_continuation_and_unparsed_lines():
    entries = parse_slog2info_output((FIXTURES / "slog2info_sample.txt").read_text())
    assert entries[4]["message"].endswith("continued detail line for previous entry")
    assert entries[-1] == {"raw": "this line is not in slog2info format", "parsed": False}


def test_uname_detects_qnx8():
    u = parse_uname("QNX localhost 8.0.0 2024/09/24-16:20:45EDT x86pc x86_64\n")
    assert u["is_qnx8"] and u["release"] == "8.0.0" and u["machine"] == "x86_64"
    assert not parse_uname("QNX localhost 7.1.0 2020/10/10 x86pc x86_64")["is_qnx8"]
    assert not parse_uname("Linux host 6.8.0 #1 SMP x86_64 GNU/Linux")["is_qnx8"]


def test_df_parses_qnx_style_rows():
    raw = (
        "Filesystem            Size      Used Available Capacity  Mounted on\n"
        "/dev/hd0t178          1.0G      120M      904M      12%  /data/\n"
    )
    rows = parse_df_output(raw)
    assert rows == [
        {
            "filesystem": "/dev/hd0t178",
            "size": "1.0G",
            "used": "120M",
            "available": "904M",
            "use_percent": 12,
            "mounted_on": "/data/",
        }
    ]


def test_ifconfig_parses_io_sock_interfaces():
    ifs = {i["name"]: i for i in parse_ifconfig_output((FIXTURES / "ifconfig_sample.txt").read_text())}
    assert set(ifs) == {"lo0", "vtnet0"}
    v = ifs["vtnet0"]
    assert v["up"] and v["mtu"] == 1500 and v["ether"] == "52:54:00:12:34:56"
    assert v["inet"][0] == {"addr": "10.0.2.15", "netmask": "0xffffff00", "broadcast": "10.0.2.255"}
    assert v["status"] == "active"
    assert len(ifs["lo0"]["inet6"]) == 2


def test_split_sections():
    raw = "__QNXMCP_A__\nline1\nline2\n__QNXMCP_B__\n\n__QNXMCP_C__\nx"
    assert split_sections(raw) == {"A": "line1\nline2", "B": "", "C": "x"}


LIVE = FIXTURES / "live"


def test_slog2info_dash_S_lines_from_the_reference_guest_carry_severities():
    """`slog2info -S` prints SLOG2_<LEVEL> after the code; plain slog2info printed none, so min_severity was blind."""
    raw = (LIVE / "slog2info.txt").read_text()
    entries = parse_slog2info_output(raw)
    parsed = [e for e in entries if e["parsed"]]
    assert parsed and len(parsed) == len(entries)
    assert all(e["severity"] for e in parsed)
    assert sum(e["severity"] == "ERROR" for e in parsed) == raw.count(" SLOG2_ERROR ")
    first_err = next(e for e in parsed if e["severity"] == "ERROR")
    assert (first_err["buffer_set"], first_err["buffer"], first_err["code"], first_err["severity_level"]) == (
        "devb_eide",
        "slog",
        0,
        2,
    )
    assert first_err["message"].startswith("eide_identify_devices:")  # the SLOG2_ERROR token is not in the message


def test_slog2info_dash_S_single_line():
    line = "Dec 01 22:35:18.548 io_sock.163853 main_buffer 33 SLOG2_INFO  device_attach: iousb0 attach returned 6"
    (e,) = parse_slog2info_output(line)
    assert (e["severity"], e["severity_level"], e["code"], e["message"]) == (
        "INFO",
        5,
        33,
        "device_attach: iousb0 attach returned 6",
    )


def _ring_threads():
    rows = parse_pidin_output((LIVE / "pidin_ring_server.txt").read_text())
    return rows, {r["thread_name"]: r for r in rows if r["name"] == "ring_server"}


def test_pidin_reports_thread_names_last_cpu_and_runmask_from_the_reference_guest():
    """Captured while samples/linux_port_demo_ported ran: the receiver pins itself to CPU 0."""
    _, ring = _ring_threads()
    rx, main = ring["ring_rx"], ring["ring_main"]
    assert (rx["tid"], rx["priority"], rx["priority_num"], rx["policy"], rx["state"]) == (
        2,
        "15r",
        15,
        "RR",
        "SIGWAITINFO",
    )
    assert (rx["runmask"], rx["runmask_cpus"], rx["inherit_mask"], rx["last_cpu"]) == (
        "0x00000001",
        [0],
        "0x00000003",
        0,
    )
    assert (main["priority"], main["runmask_cpus"]) == ("10r", [0, 1])


def test_pidin_columns_with_spaces_unknown_state_and_no_cpu():
    rows, _ = _ring_threads()
    raw = (LIVE / "pidin_ring_server.txt").read_text()
    data_rows = [ln for ln in raw.splitlines()[1:] if ln.strip() and not ln.startswith("\t")]
    assert len(rows) == len(data_rows)
    assert all(r["runmask"] and r["inherit_mask"] for r in rows)
    iosock = next(r for r in rows if r["name"] == "io-sock" and r["tid"] == 1)
    assert (iosock["thread_name"], iosock["priority"]) == ("io-sock main", "21r")
    pool = next(r for r in rows if r["thread_name"] == "proc_pool_manager")
    assert pool["state"] == "???"
    sporadic = next(r for r in rows if r["thread_name"] == "sched_sporadic")
    assert sporadic["last_cpu"] is None  # pidin prints 65535 when there is no last CPU


def test_pidin_older_layout_still_parses_without_the_new_fields():
    rows = parse_pidin_output((FIXTURES / "pidin_sample.txt").read_text())
    assert len(rows) == 6
    assert rows[-1]["blocked_on"] == "(0x8048a2c)" and rows[-1]["thread_name"] is None and rows[-1]["runmask"] is None
