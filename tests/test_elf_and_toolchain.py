from pathlib import Path

import pytest

from qnx_mcp.elf_check import inspect_elf, verify_qnx_binary
from qnx_mcp.toolchain import generate_cmake_toolchain, write_cmake_toolchain

REPO = Path(__file__).resolve().parents[1]


def test_qnx_x86_64_elf_accepted(elf_factory):
    v = verify_qnx_binary(elf_factory(), "x86_64")
    assert v["ok"] and v["elf"]["is_qnx"] and v["elf"]["interpreter"] == "/usr/lib/ldqnx-64.so.2"


def test_linux_elf_rejected_with_qcc_hint(elf_factory):
    v = verify_qnx_binary(elf_factory(interp="/lib64/ld-linux-x86-64.so.2", note_owner="GNU"), "x86_64")
    assert not v["ok"] and "Linux ELF" in v["reason"] and "qcc -Vgcc_ntox86_64" in v["reason"]


def test_arch_mismatch_rejected(elf_factory):
    v = verify_qnx_binary(elf_factory(machine=183), "x86_64")
    assert not v["ok"] and "aarch64" in v["reason"]
    assert verify_qnx_binary(elf_factory("a64", machine=183), "aarch64le")["ok"]


def test_qnx_note_identifies_static_binary(elf_factory):
    info = inspect_elf(elf_factory(interp=None, note_owner="QNX", e_type=2))
    assert info["is_qnx"] and info["type"] == "EXEC" and info["note_owners"] == ["QNX"]


def test_unknown_os_elf_warns_and_non_elf_rejected(elf_factory, tmp_path):
    v = verify_qnx_binary(elf_factory(interp=None), "x86_64")
    assert v["ok"] and "warning" in v
    (tmp_path / "script.sh").write_text("#!/bin/sh\necho hi\n")
    assert not verify_qnx_binary(tmp_path / "script.sh", "x86_64")["ok"]


@pytest.mark.parametrize("arch,variant,proc", [("x86_64", "gcc_ntox86_64", "x86_64"),
                                               ("aarch64le", "gcc_ntoaarch64le", "aarch64")])
def test_toolchain_generation(arch, variant, proc):
    t = generate_cmake_toolchain(arch)
    assert "set(CMAKE_SYSTEM_NAME QNX)" in t
    assert f"set(CMAKE_SYSTEM_PROCESSOR {proc})" in t
    assert f"set(CMAKE_C_COMPILER_TARGET {variant})" in t and f"set(CMAKE_CXX_COMPILER_TARGET {variant})" in t
    assert "_gpp" not in t  # QNX 8.0 uses libc++, not the removed GNU libstdc++ variant
    assert t.count("(") == t.count(")")


def test_toolchain_rejects_unknown_arch():
    with pytest.raises(ValueError):
        generate_cmake_toolchain("armv7le")


def test_checked_in_toolchains_match_generator():
    for arch in ("x86_64", "aarch64le"):
        assert (REPO / "toolchains" / f"qnx800-{arch}.cmake").read_text() == generate_cmake_toolchain(arch)


def test_write_toolchain_overwrite_protection(tmp_path):
    out = write_cmake_toolchain(tmp_path, arch="aarch64le")
    assert out["path"].endswith("qnx800-aarch64le.cmake") and out["compiler_variant"] == "gcc_ntoaarch64le"
    with pytest.raises(FileExistsError):
        write_cmake_toolchain(Path(out["path"]), arch="aarch64le")
    assert write_cmake_toolchain(Path(out["path"]), arch="aarch64le", overwrite=True)["ok"]
    with pytest.raises(ValueError):
        write_cmake_toolchain(tmp_path / "toolchain.txt")
