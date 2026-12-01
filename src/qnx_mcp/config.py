"""Configuration model for qnx-mcp.

All settings come from environment variables so the same server binary can be
pointed at a shared QEMU VM (port 2222) or a dedicated one (e.g. port 2223)
purely through the MCP client's ``env`` block.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator

#: Remote directories qnx-mcp must never write into (shared with other projects).
FORBIDDEN_REMOTE_PREFIXES = ("/data/aegis",)

#: Conservative character set for remote paths we build ourselves.
_SAFE_REMOTE_PATH = re.compile(r"^/[A-Za-z0-9._/\-]*$")

SUPPORTED_ARCHES = ("x86_64", "aarch64le")


def sdp_candidates() -> list[Path]:
    """Ordered list of places a QNX SDP 8.0 install commonly lives."""
    home = Path.home()
    cands: list[Path] = []
    env_dir = os.environ.get("QNX_SDP_DIR")
    if env_dir:
        cands.append(Path(env_dir).expanduser())
    # If the user already sourced qnxsdp-env.sh, QNX_HOST=<sdp>/host/linux/x86_64
    qnx_host = os.environ.get("QNX_HOST")
    if qnx_host:
        cands.append(Path(qnx_host).expanduser().parents[2])
    cands += [
        home / "qnx800",
        home / "qnx" / "qnx800",
        home / "qnx" / "qnxsdp-8.0",
        Path("/opt/qnx800"),
        Path("/opt/qnx/qnx800"),
    ]
    seen, out = set(), []
    for c in cands:
        if str(c) not in seen:
            seen.add(str(c))
            out.append(c)
    return out


def discover_sdp_dir() -> Path:
    """Return the first candidate containing ``qnxsdp-env.sh`` (or the first candidate)."""
    cands = sdp_candidates()
    for c in cands:
        if (c / "qnxsdp-env.sh").is_file():
            return c
    return cands[0]


#: Key that scripts/bootstrap_qnx_qemu.sh creates; only its .pub is baked into the guest image.
BOOTSTRAP_SSH_KEY = "~/.ssh/qnxvm_ed25519"
#: Used only when the bootstrap key does not exist (e.g. a guest provisioned some other way).
FALLBACK_SSH_KEY = "~/.ssh/id_ed25519"
DEFAULT_SSH_PORT = 2222


def _env_port() -> int:
    raw = os.environ.get("QNX_TARGET_PORT") or os.environ.get("QNX_SSH_PORT") or str(DEFAULT_SSH_PORT)
    return int(raw)


def default_ssh_key() -> Path:
    """``$QNX_SSH_KEY`` exactly as given if set; else the bootstrap key if it exists; else ``id_ed25519``."""
    explicit = os.environ.get("QNX_SSH_KEY")
    if explicit:
        return Path(explicit).expanduser()
    bootstrap = Path(BOOTSTRAP_SSH_KEY).expanduser()
    return bootstrap if bootstrap.is_file() else Path(FALLBACK_SSH_KEY).expanduser()


class QnxMcpConfig(BaseModel):
    # Values from environment variables (default_factory) must be validated too.
    model_config = ConfigDict(validate_default=True)

    sdp_dir: Path = Field(default_factory=discover_sdp_dir)
    target_host: str = Field(default_factory=lambda: os.environ.get("QNX_TARGET_HOST", "127.0.0.1"))
    target_port: int = Field(default_factory=_env_port, ge=1, le=65535)
    target_user: str = Field(default_factory=lambda: os.environ.get("QNX_TARGET_USER", "root"))
    ssh_key: Path = Field(default_factory=default_ssh_key)
    remote_workdir: str = Field(default_factory=lambda: os.environ.get("QNX_REMOTE_WORKDIR", "/data/qnx-mcp"))
    default_arch: str = Field(default_factory=lambda: os.environ.get("QNX_ARCH", "x86_64"))
    command_timeout_s: int = Field(default_factory=lambda: int(os.environ.get("QNX_CMD_TIMEOUT_S", "120")))
    vm_dir: Path | None = Field(
        default_factory=lambda: Path(os.environ["QNX_VM_DIR"]).expanduser() if os.environ.get("QNX_VM_DIR") else None
    )

    @field_validator("remote_workdir")
    @classmethod
    def _check_remote_workdir(cls, v: str) -> str:
        v = v.rstrip("/") or "/"
        if not _SAFE_REMOTE_PATH.match(v) or ".." in v.split("/"):
            raise ValueError(f"unsafe remote_workdir {v!r}: use an absolute path of [A-Za-z0-9._/-]")
        for bad in FORBIDDEN_REMOTE_PREFIXES:
            if v == bad or v.startswith(bad + "/"):
                raise ValueError(f"remote_workdir {v!r} is inside protected directory {bad}")
        if v in ("/", "/data"):
            raise ValueError("remote_workdir must be a dedicated sub-directory, e.g. /data/qnx-mcp")
        return v

    @field_validator("default_arch")
    @classmethod
    def _check_arch(cls, v: str) -> str:
        if v not in SUPPORTED_ARCHES:
            raise ValueError(f"QNX_ARCH must be one of {SUPPORTED_ARCHES}, got {v!r}")
        return v

    @property
    def endpoint(self) -> str:
        return f"{self.target_user}@{self.target_host}:{self.target_port}"


def load_config() -> QnxMcpConfig:
    return QnxMcpConfig()
