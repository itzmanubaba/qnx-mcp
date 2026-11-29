import pytest
from pydantic import ValidationError

from qnx_mcp.config import QnxMcpConfig, discover_sdp_dir


def test_remote_workdir_guards():
    for bad in ["/data/aegis", "/data/aegis/sub", "relative/dir", "/data/../etc", "/data", "/", "/tmp/a b"]:
        with pytest.raises(ValidationError):
            QnxMcpConfig(remote_workdir=bad)
    assert QnxMcpConfig(remote_workdir="/data/qnx-mcp/").remote_workdir == "/data/qnx-mcp"


def test_remote_workdir_from_env_is_validated(monkeypatch):
    monkeypatch.setenv("QNX_REMOTE_WORKDIR", "/data/aegis")
    with pytest.raises(ValidationError):
        QnxMcpConfig()


def test_port_and_arch_from_env(monkeypatch):
    monkeypatch.delenv("QNX_TARGET_PORT", raising=False)
    monkeypatch.setenv("QNX_SSH_PORT", "2223")
    monkeypatch.setenv("QNX_ARCH", "aarch64le")
    c = QnxMcpConfig()
    assert c.target_port == 2223 and c.default_arch == "aarch64le" and c.endpoint.endswith(":2223")
    monkeypatch.setenv("QNX_ARCH", "ppcbe")
    with pytest.raises(ValidationError):
        QnxMcpConfig()


def test_sdp_discovery_prefers_dir_with_env_script(monkeypatch, tmp_path):
    sdp = tmp_path / "qnx800"
    sdp.mkdir()
    (sdp / "qnxsdp-env.sh").write_text("")
    monkeypatch.setenv("QNX_SDP_DIR", str(tmp_path / "missing"))
    monkeypatch.setenv("QNX_HOST", str(sdp / "host" / "linux" / "x86_64"))
    assert discover_sdp_dir() == sdp
