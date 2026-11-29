"""Pure-Python ELF inspection used to verify a binary *is a QNX ELF for the right CPU*
before it is copied to the target.

QNX binaries are identified by either a PT_INTERP of ``ldqnx*.so`` (dynamic
executables) or an ELF note owned by ``"QNX"`` (present in qcc output, including
static executables and shared objects).  Linux binaries are recognised by a
``ld-linux*`` interpreter or a ``GNU`` ABI-tag note and are rejected with a clear hint.
No ``readelf``/``file`` dependency is required; ``file`` is consulted only for an
optional human-readable description.
"""

from __future__ import annotations

import shutil
import struct
import subprocess
from pathlib import Path

EM_NAMES: dict[int, str] = {3: "x86", 40: "arm", 62: "x86_64", 183: "aarch64", 243: "riscv"}
ARCH_TO_EM: dict[str, int] = {"x86_64": 62, "aarch64le": 183, "aarch64": 183}
ET_NAMES = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
PT_INTERP, PT_NOTE = 3, 4
SHT_NOTE = 7
MAX_READ = 64 * 1024 * 1024


class ElfError(ValueError):
    pass


def _parse_notes(blob: bytes, endian: str) -> list[str]:
    owners: list[str] = []
    off = 0
    while off + 12 <= len(blob):
        namesz, descsz, _ntype = struct.unpack_from(endian + "III", blob, off)
        off += 12
        name = blob[off : off + namesz].rstrip(b"\0").decode("ascii", "replace")
        off += (namesz + 3) & ~3
        off += (descsz + 3) & ~3
        if name:
            owners.append(name)
        if namesz == 0 and descsz == 0:
            break
    return owners


def inspect_elf(path: Path) -> dict:
    """Return ELF identification facts for ``path``; raises :class:`ElfError` if not ELF."""
    path = Path(path)
    data = path.read_bytes()[:MAX_READ]
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ElfError(f"{path.name} is not an ELF file")
    ei_class, ei_data, ei_osabi = data[4], data[5], data[7]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        raise ElfError(f"{path.name}: unsupported ELF class/data ({ei_class}/{ei_data})")
    endian = "<" if ei_data == 1 else ">"
    is64 = ei_class == 2
    if is64:
        (
            e_type,
            e_machine,
            _v,
            _entry,
            e_phoff,
            e_shoff,
            _flags,
            _ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            _shstrndx,
        ) = struct.unpack_from(endian + "HHIQQQIHHHHHH", data, 16)
    else:
        (
            e_type,
            e_machine,
            _v,
            _entry,
            e_phoff,
            e_shoff,
            _flags,
            _ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            _shstrndx,
        ) = struct.unpack_from(endian + "HHIIIIIHHHHHH", data, 16)

    interp: str | None = None
    note_owners: list[str] = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + e_phentsize > len(data):
            break
        if is64:
            p_type, _pf, p_offset, _va, _pa, p_filesz = struct.unpack_from(endian + "IIQQQQ", data, off)
        else:
            p_type, p_offset, _va, _pa, p_filesz = struct.unpack_from(endian + "IIIII", data, off)
        seg = data[p_offset : p_offset + p_filesz]
        if p_type == PT_INTERP:
            interp = seg.rstrip(b"\0").decode("ascii", "replace")
        elif p_type == PT_NOTE:
            note_owners += _parse_notes(seg, endian)
    if not note_owners:  # relocatable objects have no program headers: use section headers
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if off + e_shentsize > len(data):
                break
            if is64:
                _n, sh_type, _f, _a, sh_offset, sh_size = struct.unpack_from(endian + "IIQQQQ", data, off)
            else:
                _n, sh_type, _f, _a, sh_offset, sh_size = struct.unpack_from(endian + "IIIIII", data, off)
            if sh_type == SHT_NOTE:
                note_owners += _parse_notes(data[sh_offset : sh_offset + sh_size], endian)

    interp_l = (interp or "").lower()
    is_qnx = "ldqnx" in interp_l or "QNX" in note_owners
    is_linux = (
        "ld-linux" in interp_l or "/lib64/ld-" in interp_l or ei_osabi == 3 or (not is_qnx and "GNU" in note_owners)
    )
    return {
        "path": str(path),
        "class": "ELF64" if is64 else "ELF32",
        "endianness": "little" if ei_data == 1 else "big",
        "type": ET_NAMES.get(e_type, str(e_type)),
        "machine": EM_NAMES.get(e_machine, f"EM_{e_machine}"),
        "e_machine": e_machine,
        "osabi": ei_osabi,
        "interpreter": interp,
        "note_owners": sorted(set(note_owners)),
        "is_qnx": bool(is_qnx),
        "is_linux": bool(is_linux and not is_qnx),
    }


def describe_with_file(path: Path) -> str | None:
    exe = shutil.which("file")
    if not exe:
        return None
    try:
        return subprocess.run([exe, "-b", str(path)], capture_output=True, text=True, timeout=5).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


def verify_qnx_binary(path: Path, arch: str) -> dict:
    """Check that ``path`` is a QNX ELF executable for ``arch``. Returns a dict with ``ok`` and ``reason``."""
    try:
        info = inspect_elf(path)
    except (ElfError, OSError, struct.error) as exc:
        return {"ok": False, "reason": str(exc)}
    info["file_description"] = describe_with_file(path)
    want = ARCH_TO_EM.get(arch)
    if want is None:
        return {"ok": False, "reason": f"unknown target arch {arch!r}", "elf": info}
    if info["is_linux"]:
        return {
            "ok": False,
            "reason": (
                f"{Path(path).name} is a Linux ELF (interpreter {info['interpreter']}). It was built with the host "
                "compiler; rebuild with `qcc -Vgcc_nto" + ("x86_64" if want == 62 else "aarch64le") + "`."
            ),
            "elf": info,
        }
    if info["e_machine"] != want:
        return {
            "ok": False,
            "reason": f"architecture mismatch: binary is {info['machine']}, target is {arch}",
            "elf": info,
        }
    if info["type"] not in ("EXEC", "DYN"):
        return {"ok": False, "reason": f"ELF type {info['type']} is not executable", "elf": info}
    if not info["is_qnx"]:
        return {
            "ok": True,
            "reason": f"{arch} ELF with no Linux markers",
            "warning": "no ldqnx*.so interpreter or QNX note found (static binary?); could not positively identify QNX",
            "elf": info,
        }
    return {"ok": True, "reason": "QNX ELF for " + arch, "elf": info}
