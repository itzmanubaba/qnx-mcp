from conftest import FIXTURES

from qnx_mcp.sdp_runner import parse_qcc_diagnostics, run_in_sdp_env
from qnx_mcp.target_ssh import parse_pidin_output, summarize_threads


def test_parse_qcc_diagnostics():
    raw = (
        "ring_server.c:11:10: fatal error: sys/epoll.h: No such file or directory\n"
        "ring_server.c:19:5: warning: implicit declaration of function 'epoll_create1'\n"
    )
    parsed = parse_qcc_diagnostics(raw)
    assert len(parsed) == 2
    assert parsed[0]["file"] == "ring_server.c"
    assert parsed[0]["line"] == 11
    assert parsed[0]["level"] == "fatal error"
    assert "QNX8-EPOLL-002" in parsed[0]["rule_ids"]


def test_parse_linker_undefined_references_and_missing_libs():
    raw = (
        "/tmp/ccA1.o: in function `main':\n"
        "ring_server.c:(.text.startup+0x3a): undefined reference to `socket'\n"
        "main.c:(.text+0x51): undefined reference to `slog2_register'\n"
        "ld: cannot find -lrt: No such file or directory\n"
    )
    d = parse_qcc_diagnostics(raw)
    msgs = {x["message"]: x for x in d}
    assert msgs["undefined reference to `socket'"]["rule_ids"] == ["QNX8-SOCK-001"]
    assert msgs["undefined reference to `slog2_register'"]["rule_ids"] == ["QNX8-SLOG2-008"]
    assert msgs["cannot find -lrt"]["rule_ids"] == ["QNX8-LIBS-032"]
    assert all(x["level"] == "linker error" for x in d)


def test_run_in_sdp_env_reports_missing_sdp(cfg):
    res = run_in_sdp_env(cfg, "qcc -V")
    assert res["ok"] is False and "qnxsdp-env.sh" in res["stderr"]


def test_run_in_sdp_env_with_fake_sdp(tmp_path, cfg):
    sdp = tmp_path / "sdp"
    sdp.mkdir()
    (sdp / "qnxsdp-env.sh").write_text("export QNX_HOST=/fake/host QNX_TARGET=/fake/target\n")
    cfg = cfg.model_copy(update={"sdp_dir": sdp})
    res = run_in_sdp_env(cfg, "echo $QNX_TARGET; echo 'x.c:1:10: fatal error: sys/epoll.h: No such file' >&2; exit 1")
    assert res["stdout"].strip() == "/fake/target"
    assert res["returncode"] == 1 and res["error_count"] == 1
    assert res["porting_hints"][0]["id"] == "QNX8-EPOLL-002"


def test_parse_pidin_output():
    raw = (
        "     pid tid name               prio STATE       Blocked\n"
        "       1   1 procnto-smp-instr    0f READY\n"
        "   45012   1 /data/qnx-mcp/rt    60f RECEIVE     1\n"
    )
    rows = parse_pidin_output(raw)
    assert len(rows) == 2
    assert rows[1]["pid"] == 45012
    assert rows[1]["priority"] == "60f"
    assert rows[1]["state"] == "RECEIVE"
    assert rows[1]["blocked_on"] == "1"


def test_parse_pidin_policy_priority_and_summary():
    rows = parse_pidin_output((FIXTURES / "pidin_sample.txt").read_text())
    assert len(rows) == 6
    rx = next(r for r in rows if r["pid"] == 4104205 and r["tid"] == 2)
    assert (rx["priority_num"], rx["policy"]) == (15, "RR")
    assert rows[0]["policy"] == "FIFO"
    s = summarize_threads(rows)
    assert s["process_count"] == 3 and s["states"]["RECEIVE"] == 3
