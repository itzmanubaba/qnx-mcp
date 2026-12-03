import json
from pathlib import Path

from qnx_mcp import server
from qnx_mcp.cli import run_cli

REPO = Path(__file__).resolve().parents[1]


def test_cli_version_and_help(capsys):
    assert run_cli(["--version"]) == 0
    assert "qnx-mcp" in capsys.readouterr().out
    assert run_cli(["--help"]) == 0
    out = capsys.readouterr().out
    for sub in ("doctor", "status", "audit", "lookup", "compile", "toolchain", "deploy", "pidin", "slog2", "trace"):
        assert sub in out


def test_cli_audit_lookup_and_toolchain(tmp_path, capsys):
    assert run_cli(["audit", str(REPO / "samples" / "linux_port_demo")]) == 0
    audit = json.loads(capsys.readouterr().out)
    assert audit["finding_count"] >= 10 and audit["summary"]["by_severity"]["error"] >= 10

    assert run_cli(["lookup", "timerfd_create", "--limit", "1"]) == 0
    lk = json.loads(capsys.readouterr().out)
    assert lk["matches"][0]["id"] == "QNX8-TIMERFD-014"

    assert run_cli(["toolchain", str(tmp_path), "--arch", "aarch64le"]) == 0
    tc = json.loads(capsys.readouterr().out)
    assert tc["ok"] and Path(tc["path"]).is_file()


def test_cli_doctor_exit_code_reflects_readiness(monkeypatch, capsys):
    monkeypatch.setattr(server, "qnx_env_check", lambda: {"summary": {"ready": True}})
    assert run_cli(["doctor"]) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["ready"] is True

    monkeypatch.setattr(server, "qnx_env_check", lambda: {"summary": {"ready": False}})
    assert run_cli(["doctor"]) == 1
    assert json.loads(capsys.readouterr().out)["summary"]["ready"] is False


def test_server_main_with_no_args_starts_mcp_stdio(monkeypatch):
    called = []
    monkeypatch.setattr(server.mcp, "run", lambda: called.append("mcp"))
    server.main([])
    assert called == ["mcp"]
