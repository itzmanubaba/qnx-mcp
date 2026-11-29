import os
import struct
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
REPO = Path(__file__).resolve().parents[1]


def make_elf(
    path: Path,
    machine: int = 62,
    interp: str | None = "/usr/lib/ldqnx-64.so.2",
    note_owner: str | None = None,
    e_type: int = 3,
) -> Path:
    """Write a minimal little-endian ELF64 with optional PT_INTERP and PT_NOTE segments."""
    phdrs, blobs = [], []
    data_off = 64 + 56 * 2
    if interp is not None:
        b = interp.encode() + b"\0"
        phdrs.append((3, data_off + sum(len(x) for x in blobs), len(b)))
        blobs.append(b)
    if note_owner is not None:
        name = note_owner.encode() + b"\0"
        pad = (4 - len(name) % 4) % 4
        b = struct.pack("<III", len(name), 4, 1) + name + b"\0" * pad + b"\0\0\0\0"
        phdrs.append((4, data_off + sum(len(x) for x in blobs), len(b)))
        blobs.append(b)
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    hdr = ident + struct.pack("<HHIQQQIHHHHHH", e_type, machine, 1, 0, 64, 0, 0, 64, 56, len(phdrs), 64, 0, 0)
    ph = b"".join(struct.pack("<IIQQQQQQ", t, 4, off, 0, 0, sz, sz, 1) for t, off, sz in phdrs)
    ph += b"\0" * (56 * 2 - len(ph))
    path.write_bytes(hdr + ph + b"".join(blobs))
    return path


@pytest.fixture(autouse=True)
def hermetic_env(monkeypatch, tmp_path):
    """No test may see the host's real SDP, VM or SSH key through QNX_* variables or ~/qnx800."""
    for key in [k for k in os.environ if k.startswith("QNX_")]:
        monkeypatch.delenv(key)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))


@pytest.fixture
def elf_factory(tmp_path):
    def _f(name="prog", **kw):
        return make_elf(tmp_path / name, **kw)

    return _f


@pytest.fixture
def cfg(monkeypatch, tmp_path):
    from qnx_mcp.config import QnxMcpConfig

    monkeypatch.setenv("QNX_SDP_DIR", str(tmp_path / "no-sdp"))
    return QnxMcpConfig(ssh_key=tmp_path / "nokey", remote_workdir="/data/qnx-mcp")
