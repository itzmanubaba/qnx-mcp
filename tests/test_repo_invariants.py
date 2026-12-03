"""Repository invariants: each test turns a mistake actually made while building qnx-mcp into a check."""

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from qnx_mcp.config import BOOTSTRAP_SSH_KEY, DEFAULT_SSH_PORT, discover_sdp_dir

REPO = Path(__file__).resolve().parents[1]
DOCS = [REPO / "README.md", REPO / "codelab" / "CODELAB.md"]
SKIP_DIRS = {".git", ".venv", ".pytest_cache", ".ruff_cache", "__pycache__", "fixtures", "captures"}
SDP_DIR = discover_sdp_dir()
HAS_SDP = (SDP_DIR / "qnxsdp-env.sh").is_file()
REAL_HOME = os.environ.get("HOME", "")


def repo_text_files():
    for path in REPO.rglob("*"):
        if path.is_file() and not SKIP_DIRS.intersection(path.relative_to(REPO).parts):
            try:
                yield path, path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue


@pytest.mark.parametrize("script", sorted((REPO / "scripts").glob("*.sh")), ids=lambda p: p.name)
def test_shell_scripts_are_executable_and_lint_clean(script):
    assert os.access(script, os.X_OK), f"{script.name} lost its executable bit"
    subprocess.run(["bash", "-n", str(script)], check=True)
    if shutil.which("shellcheck"):
        res = subprocess.run(["shellcheck", str(script)], capture_output=True, text=True)
        assert res.returncode == 0, res.stdout


@pytest.mark.parametrize("makefile", sorted(REPO.glob("samples/*/Makefile")), ids=lambda p: p.parent.name)
def test_sample_makefiles_pin_the_qnx_compiler(makefile):
    text = makefile.read_text()
    assert not re.search(r"^\s*(CC|CXX)\s*\?=", text, re.M), (
        "GNU make predefines CC=cc, so `CC ?= qcc` never applies and the build silently uses the host compiler. "
        "Use `CC := qcc -Vgcc_nto$(ARCH)`."
    )
    assert re.search(r"^\s*CC\s*:=\s*qcc\b", text, re.M)


@pytest.mark.parametrize("doc", DOCS, ids=lambda p: p.name)
def test_doc_json_examples_are_valid_json(doc):
    text = doc.read_text()
    for m in re.finditer(r"```json\n(.*?)```", text, re.S):
        line = text[: m.start()].count("\n") + 1
        try:
            json.loads(m.group(1))
        except json.JSONDecodeError as exc:
            pytest.fail(f"{doc.name}:{line}: ```json block is not valid JSON ({exc}); quote real captured values")


@pytest.mark.parametrize("doc", DOCS, ids=lambda p: p.name)
def test_docs_quote_real_values_not_placeholders(doc):
    # Value placeholders (<pid>) and repo placeholders (`git clone <this-repo>` survived until the repo went public).
    hits = re.findall(
        r"<(?:pid|port|n|k|m|placeholder)s?>|<(?:(?:this|your|the)[-_ ]?)?repo(?:sitory)?(?:[-_ ]?url)?>",
        doc.read_text(),
        re.IGNORECASE,
    )
    assert not hits, f"{doc.name} has placeholder values {sorted(set(hits))}; use docs/captures/*.json"


SECRET_PATTERNS = {
    "private key": re.compile(r"-----BEGIN (?:OPENSSH|RSA|EC|DSA) PRIVATE KEY-----"),
    "GitHub token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})"),
    "Hugging Face token": re.compile(r"\bhf_[A-Za-z0-9]{30,}"),
    "literal myQNX password": re.compile(r"-myqnx\.password\s+(?![\"']?\$)\S+"),
    "QNX license key": re.compile(r"\b[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}\b"),
}


def test_no_secrets_in_repository():
    found = [
        f"{path.relative_to(REPO)}: {name}"
        for path, text in repo_text_files()
        for name, pattern in SECRET_PATTERNS.items()
        if pattern.search(text)
    ]
    assert not found, found


@pytest.mark.skipif(not HAS_SDP, reason="QNX SDP 8.0 not installed on this host")
@pytest.mark.parametrize("sample", ["hello_rt", "linux_port_demo_ported"])
def test_c_samples_build_warning_free_with_qcc(sample, tmp_path):
    work = shutil.copytree(REPO / "samples" / sample, tmp_path / sample)
    script = f"source {SDP_DIR}/qnxsdp-env.sh >/dev/null && make -C {work} CC='qcc -Vgcc_ntox86_64 -Werror'"
    env = {**os.environ, "HOME": REAL_HOME}
    res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=180, env=env)
    assert res.returncode == 0, res.stdout + res.stderr


def test_server_defaults_match_bootstrap_script():
    """The server once defaulted to ~/.ssh/id_ed25519 while the bootstrap baked in qnxvm_ed25519: `make live` failed."""
    script = (REPO / "scripts" / "bootstrap_qnx_qemu.sh").read_text()
    key = re.search(r'^SSH_KEY="\$\{QNX_SSH_KEY:-\$HOME/([^}"]+)\}"', script, re.M)
    port = re.search(r'^SSH_PORT="\$\{QNX_SSH_PORT:-(\d+)\}"', script, re.M)
    assert key and port, "bootstrap_qnx_qemu.sh no longer declares SSH_KEY/SSH_PORT defaults in the expected form"
    assert "~/" + key.group(1) == BOOTSTRAP_SSH_KEY
    assert int(port.group(1)) == DEFAULT_SSH_PORT


@pytest.mark.skipif(shutil.which("gcc") is None, reason="host gcc not installed")
def test_linux_demo_input_is_a_working_linux_program(tmp_path):
    """The porting demo's input was once a stub that only printed a line, so a live agent port could never show
    the datagrams, the SCHED_RR receiver or log lines that the ported sample and the demo video show."""
    src = REPO / "samples" / "linux_port_demo" / "ring_server.c"
    exe = tmp_path / "ring_server"
    build = subprocess.run(
        ["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-std=gnu11", str(src), "-o", str(exe)],
        capture_output=True,
        text=True,
    )
    assert build.returncode == 0, build.stderr
    run = subprocess.run([str(exe), "-n", "5", "-i", "10"], capture_output=True, text=True, timeout=30)
    assert run.returncode == 0 and "sent=5 received=5 OK" in run.stdout, run.stdout + run.stderr


def _responses(capture: Path, tool: str):
    for step in json.loads(capture.read_text())["transcript"]:
        if step["tool"] == tool:
            yield step["response"]


@pytest.mark.parametrize("capture", sorted((REPO / "docs" / "captures").glob("*.json")), ids=lambda p: p.name)
def test_published_captures_describe_no_other_vm(capture):
    """docs/captures/verify_live_mcp.json once published another project's QEMU command line, directory and ports."""
    for res in _responses(capture, "qnx_qemu_status"):
        assert all(p["serves_configured_port"] for p in res.get("host_qemu_processes", []))
        assert not any(isinstance(p, int) for p in res.get("other_qemu_ssh_ports", []))
    # Any QEMU command line in a capture must be the configured VM's (it forwards the configured SSH port).
    for fwd in re.findall(r"hostfwd=tcp:[\d.]*:(\d+)-:22", capture.read_text()):
        assert int(fwd) == DEFAULT_SSH_PORT


def test_capture_redaction_keeps_other_vm_ports_out():
    import sys

    sys.path.insert(0, str(REPO / "scripts"))
    from _mcp_harness import redact_for_capture

    out = redact_for_capture({"other_qemu_ssh_ports": [2223, 2224], "vm_dir": "/x"})
    assert out["vm_dir"] == "/x" and "2223" not in json.dumps(out)
    assert redact_for_capture({"other_qemu_ssh_ports": []}) == {"other_qemu_ssh_ports": []}


@pytest.mark.parametrize("doc", DOCS, ids=lambda p: p.name)
def test_docs_quote_the_current_rule_count(doc):
    """The docs said "35 rules" after QNX8-SYSLOG-036 was added."""
    from qnx_mcp.porting_kb import PORTING_RULES

    pat = r"\b(\d+)(?:-rule\b| rules\b| `QNX8-\*` porting rules| QNX 8\.0 rules)"
    quoted = {int(n) for n in re.findall(pat, doc.read_text())}
    assert quoted == {len(PORTING_RULES)}


def test_readme_live_counts_match_the_published_captures():
    """README quoted 23/23 and 21/21 after the live scripts gained checks."""
    readme = (REPO / "README.md").read_text()
    for script in ("verify_live_mcp", "demo_port_loop"):
        results = json.loads((REPO / "docs" / "captures" / f"{script}.json").read_text())["results"]
        passed = sum(r["status"] == "PASS" for r in results)
        quoted = set(re.findall(rf"`{script}\.py` (\d+)/(\d+)", readme))
        assert quoted == {(str(passed), str(len(results)))}, (script, quoted, passed, len(results))


@pytest.mark.parametrize("doc", DOCS, ids=lambda p: p.name)
def test_docs_have_no_optional_stutter(doc):
    """CODELAB.md:45 once had '# optional: KVM is optional' after a wording edit."""
    assert "# optional: KVM is optional" not in doc.read_text()


@pytest.mark.skipif(not HAS_SDP or shutil.which("cmake") is None, reason="QNX SDP 8.0 + cmake required")
@pytest.mark.parametrize("arch", ["x86_64", "aarch64le"])
def test_cmake_cxx_sample_cross_compiles_for_both_qnx8_arches(arch, tmp_path):
    """Verify the generated CMake toolchain compiles C++17 (libc++) with -Werror for x86_64 and aarch64le."""
    from qnx_mcp.elf_check import verify_qnx_binary
    from qnx_mcp.toolchain import write_cmake_toolchain

    work = shutil.copytree(REPO / "samples" / "cmake_cxx_demo", tmp_path / "cmake_cxx_demo")
    tc = write_cmake_toolchain(tmp_path, arch=arch, overwrite=True)["path"]
    bdir = work / f"build-qnx-{arch}"
    script = (
        f"source {SDP_DIR}/qnxsdp-env.sh >/dev/null && "
        f"cmake -S {work} -B {bdir} -DCMAKE_TOOLCHAIN_FILE={tc} -DQNX_LINK_SOCKET=ON -DCMAKE_CXX_FLAGS='-Werror' && "
        f"cmake --build {bdir}"
    )
    res = subprocess.run(
        ["bash", "-c", script], capture_output=True, text=True, timeout=180, env={**os.environ, "HOME": REAL_HOME}
    )
    assert res.returncode == 0, res.stdout + res.stderr
    binary = bdir / "cmake_cxx_demo"
    assert binary.is_file()
    elf = verify_qnx_binary(binary, arch)
    assert elf["ok"] and elf["elf"]["is_qnx"], elf
