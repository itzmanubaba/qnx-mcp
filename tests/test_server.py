import asyncio
import json
import sys
from pathlib import Path

import pytest

from qnx_mcp import server
from qnx_mcp.target_ssh import SSH_KEY_HINT

REPO = Path(__file__).resolve().parents[1]
EXPECTED_TOOLS = {
    "qnx_env_check",
    "qnx_compile",
    "qnx_generate_cmake_toolchain",
    "qnx_port_audit",
    "qnx_lookup_porting_rule",
    "qnx_deploy_and_run",
    "qnx_inspect_pidin",
    "qnx_read_slog2",
    "qnx_capture_trace",
    "qnx_qemu_status",
}


def run(coro):
    return asyncio.run(coro)


def test_all_ten_tools_registered_with_schemas():
    tools = {t.name: t for t in run(server.mcp.list_tools())}
    assert set(tools) == EXPECTED_TOOLS
    schema = tools["qnx_generate_cmake_toolchain"].input_schema
    assert schema["properties"]["arch"]["enum"] == ["x86_64", "aarch64le"]
    assert tools["qnx_capture_trace"].input_schema["properties"]["duration_s"]["maximum"] == 30
    assert all(t.description for t in tools.values())


def test_resources_and_prompt_registered():
    uris = {str(r.uri) for r in run(server.mcp.list_resources())}
    assert {"qnx://porting-guide", "qnx://toolchain/x86_64", "qnx://toolchain/aarch64le"} <= uris
    prompts = {p.name: p for p in run(server.mcp.list_prompts())}
    assert {a.name for a in prompts["port_linux_project_to_qnx"].arguments} >= {"project_dir"}
    text = server.port_linux_project_to_qnx("/src/app")
    for step in ("qnx_port_audit", "qnx_compile", "qnx_deploy_and_run", "qnx_inspect_pidin", "qnx_read_slog2"):
        assert step in text
    assert "REMOVED in QNX 8.0" in text and "-Vgcc_ntox86_64" in text


def test_port_audit_tool_on_demo():
    res = server.qnx_port_audit(str(REPO / "samples" / "linux_port_demo"))
    assert res["finding_count"] >= 5 and res["summary"]["by_severity"]["error"] >= 3
    with pytest.raises(ValueError):
        server.qnx_port_audit("/definitely/not/here")


def test_inspect_pidin_tool_filters(monkeypatch):
    raw = (REPO / "tests" / "fixtures" / "pidin_sample.txt").read_text()
    monkeypatch.setattr(server, "ssh_exec", lambda cfg, cmd, timeout_s=15: {"ok": True, "stdout": raw, "stderr": ""})
    res = server.qnx_inspect_pidin("ring_server")
    assert res["count"] == 3 and res["summary"]["states"] == {"NANOSLEEP": 1, "RECEIVE": 1, "CONDVAR": 1}


def test_read_slog2_tool_filters(monkeypatch):
    raw = (REPO / "tests" / "fixtures" / "slog2info_sample.txt").read_text()
    monkeypatch.setattr(server, "ssh_exec", lambda cfg, cmd, timeout_s=15: {"ok": True, "stdout": raw, "stderr": ""})
    assert [e["code"] for e in server.qnx_read_slog2(buffer_filter="ring_server")["entries"]] == [13, 4]
    strict = server.qnx_read_slog2(min_severity="ERROR", keep_unknown_severity=False)
    assert (strict["count"], strict["dropped_unknown_severity_count"]) == (1, 4)
    kept = server.qnx_read_slog2(min_severity="ERROR")  # the 4 lines printed without a severity are kept
    assert (kept["count"], kept["unknown_severity_count"]) == (5, 4) and "note" in kept
    assert server.qnx_read_slog2(contains="pulse verified")["entries"][0]["buffer"] == "smoke"


def test_qemu_status_tool_parses_probe(monkeypatch):
    fx = REPO / "tests" / "fixtures"
    probe = (
        "__QNXMCP_UNAME__\nQNX localhost 8.0.0 2024/09/24-16:20:45EDT x86pc x86_64\n"
        "__QNXMCP_DF__\n/dev/hd0t178   1.0G  120M  904M  12%  /data/\n"
        "__QNXMCP_IFCONFIG__\n"
        + (fx / "ifconfig_sample.txt").read_text()
        + "__QNXMCP_IOSOCK__\n8199 proc/boot/io-sock\n"
    )
    monkeypatch.setattr(server, "ssh_exec", lambda cfg, cmd, timeout_s=15: {"ok": True, "stdout": probe, "stderr": ""})
    res = server.qnx_qemu_status()
    assert res["uname"]["is_qnx8"] and res["io_sock_running"] and res["network_up"]
    assert res["data_filesystem"][0]["use_percent"] == 12


def test_capture_trace_tool_end_to_end_with_mocks(monkeypatch, tmp_path):
    trace_txt = (REPO / "tests" / "fixtures" / "traceprinter_sample.txt").read_text()
    monkeypatch.setenv("QNX_MCP_CACHE", str(tmp_path))
    sent = []

    def fake_ssh(cfg, cmd, timeout_s=15):
        sent.append(cmd)
        return {
            "ok": True,
            "stderr": "",
            "stdout": "__QNXMCP_CMDRC__=0\n__QNXMCP_CMDOUT__\nring_server on QNX: OK\n__QNXMCP_TLLOG__\n"
            "__QNXMCP_KEV__\n-rw-r--r-- 1 root root 81920 qnxmcp_trace.kev\n",
        }

    monkeypatch.setattr(server, "ssh_exec", fake_ssh)

    def fake_download(cfg, remote, local, timeout_s=60):
        local.write_bytes(b"KEV")
        return {"ok": True, "bytes": 3, "stderr": ""}

    def fake_sdp(cfg, command, cwd=None, timeout_s=None, extra_env=None):
        out = command.split("> ")[-1].strip("'")
        Path(out).write_text(trace_txt)
        return {"ok": True, "stderr": ""}

    monkeypatch.setattr(server, "ssh_download", fake_download)
    monkeypatch.setattr(server, "run_in_sdp_env", fake_sdp)
    res = server.qnx_capture_trace("/data/qnx-mcp/ring_server -n 5")
    assert res["ok"] and res["command_exit_code"] == 0 and res["decoder"].startswith("host traceprinter")
    assert res["summary"]["focus_pids"] == [4100]
    assert "MUTEX_CONTENTION" in {a["code"] for a in res["summary"]["advisories"]}
    # The .kev is deleted from the guest's small /data once decoded.
    assert sent[-1] == "rm -f /data/qnx-mcp/qnxmcp_trace.kev" and res["remote_kev_removed"] is True


def test_trace_script_quotes_command():
    script = server._trace_script("/data/qnx-mcp", "echo 'hi'; ls", 2)
    assert "sh -c 'echo '\"'\"'hi'\"'\"'; ls'" in script and "tracelogger -w -s 3" in script


def test_stdio_transport_keeps_stdout_clean_and_serves_tools(tmp_path):
    """Spawn the real server over stdio with the official MCP client SDK."""
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    async def go(errlog):
        params = StdioServerParameters(
            command=sys.executable, args=["-m", "qnx_mcp.server"], env={"QNX_MCP_LOG_LEVEL": "DEBUG"}
        )
        async with stdio_client(params, errlog=errlog) as (r, w), ClientSession(r, w) as s:
            await s.initialize()
            names = {t.name for t in (await s.list_tools()).tools}
            res = await s.call_tool("qnx_lookup_porting_rule", {"query": "timerfd_create"})
            guide = await s.read_resource("qnx://toolchain/x86_64")
            return names, json.loads(res.content[0].text), guide

    with (tmp_path / "stderr.log").open("w") as errlog:
        names, payload, guide = asyncio.run(go(errlog))
    assert names == EXPECTED_TOOLS
    assert payload["matches"][0]["id"] == "QNX8-TIMERFD-014"
    assert "gcc_ntox86_64" in guide.contents[0].text
    assert "qnx-mcp" in (tmp_path / "stderr.log").read_text()  # debug logs went to stderr, not the JSON-RPC pipe


def test_env_check_reachable_when_remote_workdir_does_not_exist_yet(monkeypatch):
    monkeypatch.setattr(server, "host_tool_check", lambda cfg: {"ok": True})
    uname = "QNX qnxmcp 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64"
    missing = "ls: /data/qnx-mcp: No such file or directory\n"
    reply = {"ok": False, "returncode": 1, "stdout": f"{uname}\n__QNXMCP_WORKDIR__\n{missing}", "stderr": ""}
    monkeypatch.setattr(server, "ssh_exec", lambda cfg, cmd, **kw: reply)
    res = server.qnx_env_check()
    assert res["target"]["reachable"] and not res["target"]["remote_workdir_exists"]
    assert res["summary"]["ready"]


def test_env_check_unreachable_on_ssh_transport_failure(monkeypatch):
    monkeypatch.setattr(server, "host_tool_check", lambda cfg: {"ok": True})
    reply = {"ok": False, "returncode": 255, "stdout": "", "stderr": "Connection refused"}
    monkeypatch.setattr(server, "ssh_exec", lambda cfg, cmd, **kw: reply)
    res = server.qnx_env_check()
    assert not res["target"]["reachable"] and not res["summary"]["ready"]


DENIED = {
    "ok": False,
    "returncode": 255,
    "stdout": "",
    "stderr": "root@127.0.0.1: Permission denied (publickey,keyboard-interactive).\n",
}


def test_env_check_names_the_ssh_key_when_guest_rejects_it(monkeypatch):
    monkeypatch.setattr(server, "host_tool_check", lambda cfg: {"ok": True})
    monkeypatch.setattr(server, "ssh_exec", lambda cfg, cmd, **kw: DENIED)
    res = server.qnx_env_check()
    assert not res["target"]["reachable"]
    assert res["target"]["hint"].startswith(SSH_KEY_HINT)


def test_env_check_has_no_key_hint_when_vm_is_down(monkeypatch):
    monkeypatch.setattr(server, "host_tool_check", lambda cfg: {"ok": True})
    reply = {"ok": False, "returncode": 255, "stdout": "", "stderr": "Connection refused"}
    monkeypatch.setattr(server, "ssh_exec", lambda cfg, cmd, **kw: reply)
    assert server.qnx_env_check()["target"]["hint"] is None


def test_qemu_status_names_the_ssh_key_even_when_qemu_runs(monkeypatch):
    monkeypatch.setattr(server, "_qemu_processes", lambda port: [{"serves_configured_port": True}])
    monkeypatch.setattr(server, "ssh_exec", lambda cfg, cmd, **kw: DENIED)
    res = server.qnx_qemu_status()
    assert not res["ssh_reachable"]
    assert res["hint"].startswith(SSH_KEY_HINT)
    assert "install QNX SDP" not in res["hint"] and "boot the VM" not in res["hint"]


def test_read_slog2_asks_for_severities_and_filters_real_guest_logs(monkeypatch):
    """qnx_read_slog2 once ran plain `slog2info`, which prints no severity, so min_severity could not filter."""
    raw = (REPO / "tests" / "fixtures" / "live" / "slog2info.txt").read_text()
    sent = []

    def fake(cfg, cmd, timeout_s=15):
        sent.append(cmd)
        return {"ok": True, "stdout": raw, "stderr": ""}

    monkeypatch.setattr(server, "ssh_exec", fake)
    res = server.qnx_read_slog2(min_severity="ERROR", tail=2000)
    assert sent[-1].startswith("slog2info -S ")
    worst = sum(raw.count(f" SLOG2_{s} ") for s in ("SHUTDOWN", "CRITICAL", "ERROR"))
    assert worst and res["count"] == worst
    assert {e["severity"] for e in res["entries"]} <= {"SHUTDOWN", "CRITICAL", "ERROR"}
    assert res["unknown_severity_count"] == 0 and "note" not in res
    strict = server.qnx_read_slog2(min_severity="ERROR", tail=2000, keep_unknown_severity=False)
    assert (strict["count"], strict["dropped_unknown_severity_count"]) == (worst, 0)
    assert "unknown_severity_count" not in server.qnx_read_slog2(tail=5)


def test_inspect_pidin_asks_for_thread_names_cpu_and_runmask(monkeypatch):
    raw = (REPO / "tests" / "fixtures" / "live" / "pidin_ring_server.txt").read_text()
    sent = []

    def fake(cfg, cmd, timeout_s=15):
        sent.append(cmd)
        return {"ok": True, "stdout": raw, "stderr": ""}

    monkeypatch.setattr(server, "ssh_exec", fake)
    res = server.qnx_inspect_pidin("ring_rx")  # matches the thread name, not only the process name
    assert all(f in sent[-1] for f in ("%h", "%l", "%i"))
    assert res["count"] == 1
    (rx,) = res["threads"]
    assert (rx["name"], rx["thread_name"], rx["priority"], rx["runmask_cpus"]) == ("ring_server", "ring_rx", "15r", [0])
    assert server.qnx_inspect_pidin("ring_server")["count"] == 2


OTHER_VM = {
    "pid": 4242,
    "ssh_forward_ports": [2223],
    "serves_configured_port": False,
    "cwd": "/srv/someone-elses-vm",
    "cmdline": "qemu-system-x86_64 -drive file=/srv/someone-elses-vm/disk.vmdk hostfwd=tcp:127.0.0.1:2223-:22",
}
OUR_VM = {
    "pid": 1000,
    "ssh_forward_ports": [2222],
    "serves_configured_port": True,
    "cwd": "/home/me/qnxvm-mcp",
    "cmdline": "qemu-system-x86_64 hostfwd=tcp:127.0.0.1:2222-:22",
}


def test_qemu_status_reports_nothing_about_other_vms_but_their_ssh_port(monkeypatch):
    """qnx_qemu_status once returned every QEMU on the host, with another project's command line and directory."""
    monkeypatch.setattr(server, "_qemu_processes", lambda port: [OUR_VM, OTHER_VM])
    monkeypatch.setattr(
        server,
        "ssh_exec",
        lambda cfg, cmd, **kw: {"ok": False, "returncode": 255, "stdout": "", "stderr": "Connection refused"},
    )
    res = server.qnx_qemu_status()
    assert res["host_qemu_processes"] == [OUR_VM]
    assert res["other_qemu_ssh_ports"] == [2223]
    assert res["vm_dir"] == "/home/me/qnxvm-mcp"
    flat = json.dumps(res)
    assert "someone-elses-vm" not in flat and "4242" not in flat


def test_qemu_status_hint_mentions_other_ports_when_ours_is_not_running(monkeypatch):
    monkeypatch.setattr(server, "_qemu_processes", lambda port: [OTHER_VM])
    monkeypatch.setattr(
        server,
        "ssh_exec",
        lambda cfg, cmd, **kw: {"ok": False, "returncode": 255, "stdout": "", "stderr": "Connection refused"},
    )
    res = server.qnx_qemu_status()
    assert res["host_qemu_processes"] == [] and res["vm_dir"] is None
    assert "boot the VM" in res["hint"] and "[2223]" in res["hint"]
    assert "someone-elses-vm" not in json.dumps(res)


def test_port_prompt_compiles_before_patching_and_moves_logging_to_slog2():
    text = server.port_linux_project_to_qnx("/src/app")
    assert text.index("2b.") < text.index("4. Patch") and "UNMODIFIED" in text
    assert "slog2_register + slog2f" in text and "probe" in text
    assert "calling thread" in text and "0 error-severity" in text
    assert "background=true" in text and "qnx_capture_trace" in text and "avoid shell" in text
    assert "probe" in server.INSTRUCTIONS and "slog2" in server.INSTRUCTIONS and "avoid shell" in server.INSTRUCTIONS


def test_find_elf_artifacts_skips_cmake_internal_binaries(tmp_path, elf_factory):
    """CMake puts CompilerIdC/a.out inside CMakeFiles/, which once sorted ahead of the real binary."""
    proj = tmp_path / "proj"
    cmake_dir = proj / "build-qnx-x86_64" / "CMakeFiles" / "3.28.3" / "CompilerIdC"
    cmake_dir.mkdir(parents=True)
    real_dir = proj / "build-qnx-x86_64"
    sample = elf_factory("sample_elf")
    (cmake_dir / "a.out").write_bytes(sample.read_bytes())
    (real_dir / "real_app").write_bytes(sample.read_bytes())
    arts = server._find_elf_artifacts(proj, since=0.0, arch="x86_64")
    assert [Path(a["path"]).name for a in arts] == ["real_app"]
