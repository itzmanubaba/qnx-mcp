import subprocess

import pytest

from qnx_mcp import target_ssh
from qnx_mcp.target_ssh import UnsafeArgument, deploy_and_run_binary, quote_args, safe_remote_name, ssh_exec


class FakeRun:
    """Records subprocess.run calls and replies from a scripted list of (returncode, stdout, stderr)."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        rc, out, err = self.replies.pop(0) if self.replies else (0, "", "")
        if isinstance(rc, Exception):
            raise rc
        text = kw.get("text")
        return subprocess.CompletedProcess(cmd, rc, out if text else out.encode(), err if text else err.encode())


@pytest.fixture
def fake(monkeypatch):
    def _install(replies):
        f = FakeRun(replies)
        monkeypatch.setattr(target_ssh.subprocess, "run", f)
        monkeypatch.setattr("qnx_mcp.elf_check.describe_with_file", lambda path: None)
        return f

    return _install


def test_quote_args_and_names_are_safe():
    assert quote_args(["a b", "$(reboot)", "x;y"]) == "'a b' '$(reboot)' 'x;y'"
    assert safe_remote_name("../../etc/my prog") == "my_prog"
    with pytest.raises(UnsafeArgument):
        quote_args(["bad\x00"])
    with pytest.raises(UnsafeArgument):
        safe_remote_name("...")


def test_ssh_exec_builds_batch_mode_command(fake, cfg):
    f = fake([(0, "QNX localhost 8.0.0\n", "")])
    res = ssh_exec(cfg, "uname -a")
    cmd = f.calls[0]
    assert res["ok"] and cmd[0] == "ssh" and cmd[-1] == "uname -a"
    assert "BatchMode=yes" in cmd and "-p" in cmd and str(cfg.target_port) in cmd
    assert cmd[-2] == "root@127.0.0.1"


def test_ssh_exec_timeout_is_reported(fake, cfg):
    fake([(subprocess.TimeoutExpired("ssh", 3), "", "")])
    res = ssh_exec(cfg, "sleep 100", timeout_s=3)
    assert res["returncode"] == 124 and res["timed_out"]


def test_deploy_refuses_linux_binary_before_any_ssh(fake, cfg, elf_factory):
    f = fake([])
    res = deploy_and_run_binary(cfg, elf_factory(interp="/lib64/ld-linux-x86-64.so.2"))
    assert res["stage"] == "elf_check" and not res["ok"]
    assert f.calls == []


def test_deploy_full_flow_quotes_paths_and_args(fake, cfg, elf_factory):
    f = fake([(0, "", ""), (0, "", ""), (0, "QNX 8.0 smoke OK\n", "")])
    res = deploy_and_run_binary(cfg, elf_factory("hello_rt"), args=["-n", "3; reboot"])
    assert res["ok"] and res["stdout"] == "QNX 8.0 smoke OK\n" and res["upload_method"] == "scp"
    mkdir, scp, run = f.calls
    assert mkdir[-1] == "mkdir -p /data/qnx-mcp"
    assert scp[0] == "scp" and scp[-1] == "root@127.0.0.1:/data/qnx-mcp/hello_rt"
    assert run[-1] == "chmod +x /data/qnx-mcp/hello_rt && cd /data/qnx-mcp && /data/qnx-mcp/hello_rt -n '3; reboot'"


def test_deploy_falls_back_to_ssh_cat_when_scp_fails(fake, cfg, elf_factory):
    f = fake([(0, "", ""), (1, "", "sftp-server: not found"), (0, "", ""), (0, "ok", "")])
    res = deploy_and_run_binary(cfg, elf_factory())
    assert res["ok"] and res["upload_method"] == "ssh-cat"
    assert f.calls[2][-1] == "cat > /data/qnx-mcp/prog"


def test_deploy_background_returns_pid(fake, cfg, elf_factory):
    f = fake([(0, "", ""), (0, "", ""), (0, "__QNXMCP_PID__=4104205\n", "")])
    res = deploy_and_run_binary(cfg, elf_factory("ring_server"), args=["-H", "5000"], background=True)
    assert res["ok"] and res["pid"] == 4104205 and res["output_file"] == "/data/qnx-mcp/ring_server.out"
    # Only the binary may be backgrounded; `a && b && bin &` makes $! a subshell pid (bug seen on QNX 8.0).
    remote = f.calls[-1][-1]
    setup, _, spawn = remote.partition("; ")
    assert "&&" in setup and "&&" not in spawn and spawn.startswith("/data/qnx-mcp/ring_server ")


def test_deploy_timeout_triggers_slay_cleanup(fake, cfg, elf_factory):
    f = fake([(0, "", ""), (0, "", ""), (subprocess.TimeoutExpired("ssh", 2), "", ""), (0, "", "")])
    res = deploy_and_run_binary(cfg, elf_factory("spin"), timeout_s=2)
    assert res["returncode"] == 124 and res["cleanup"] == "slay sent"
    assert f.calls[-1][-1].startswith("slay -f spin")


def test_missing_local_binary(cfg, tmp_path):
    res = deploy_and_run_binary(cfg, tmp_path / "nope")
    assert not res["ok"] and res["stage"] == "local"
