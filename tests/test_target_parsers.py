from conftest import FIXTURES

from qnx_mcp.target_ssh import (
    parse_df_output,
    parse_ifconfig_output,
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
