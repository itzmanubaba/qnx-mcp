"""Run parsers against REAL captures saved by `scripts/verify_live_mcp.py --save-fixtures`."""

import gzip
from pathlib import Path

import pytest

from qnx_mcp.target_ssh import parse_ifconfig_output, parse_pidin_output, parse_slog2info_output, parse_uname
from qnx_mcp.trace_parser import summarize_traceprinter_text

LIVE = Path(__file__).parent / "fixtures" / "live"
pytestmark = pytest.mark.skipif(not LIVE.is_dir() or not any(LIVE.iterdir()), reason="no live QNX captures saved")


def _read(name):
    p = LIVE / name
    if p.with_name(name + ".gz").exists():
        return gzip.decompress(p.with_name(name + ".gz").read_bytes()).decode()
    if not p.exists():
        pytest.skip(f"{name} not captured")
    return p.read_text()


def test_live_uname_is_qnx8():
    assert parse_uname(_read("uname.txt"))["is_qnx8"]


def test_live_pidin_parses_most_rows():
    raw = _read("pidin.txt")
    rows = parse_pidin_output(raw)
    data_lines = [ln for ln in raw.splitlines()[1:] if ln.strip() and not ln.startswith("\t")]
    assert rows and len(rows) >= 0.95 * len(data_lines)


def test_live_slog2info_parses_most_lines():
    entries = parse_slog2info_output(_read("slog2info.txt"))
    assert entries and sum(e["parsed"] for e in entries) >= 0.8 * len(entries)


def test_live_ifconfig_has_loopback():
    assert any(i["name"].startswith("lo") for i in parse_ifconfig_output(_read("ifconfig.txt")))


def test_live_traceprinter_has_events():
    s = summarize_traceprinter_text(_read("traceprinter.txt"), focus="hello_rt")
    assert s["event_count"] > 0 and s["focus_pids"] and s["unparsed_lines"] <= 5
