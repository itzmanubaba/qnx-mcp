"""Host-side QNX SDP 8.0 environment runner and compiler/linker diagnostic parser."""

from __future__ import annotations

import logging
import os
import re
import shlex
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .config import QnxMcpConfig
from .porting_kb import PORTING_RULES, match_diagnostics

log = logging.getLogger("qnx_mcp.sdp")

DIAG_RE = re.compile(
    r"^(?P<file>[^:\n]+):(?P<line>\d+):(?P<col>\d+):\s+(?P<level>error|warning|fatal error|note):\s+(?P<message>.+)$",
    re.MULTILINE,
)
# GNU ld:  foo.c:(.text.startup+0x3a): undefined reference to `socket'
#          /usr/bin/ld: foo.o: in function `main': ... (context line, ignored)
UNDEF_RE = re.compile(
    r"^(?:[^\n]*?\bld:\s+)?"
    r"(?P<file>[^:\n]+?):"
    r"(?:(?P<line>\d+)(?::\((?P<section>[^)]*)\))?|\((?P<section2>[^)]*)\)):\s+"
    r"undefined reference to [`'\"](?P<sym>[^'`\"]+)['`\"]",
    re.MULTILINE,
)
CANNOT_FIND_RE = re.compile(r"^(?P<prefix>.*?)cannot find -l(?P<lib>[\w+.-]+)", re.MULTILINE)
MAX_OUTPUT_CHARS = 20000


@dataclass
class CompilerDiagnostic:
    file: str
    line: int
    col: int
    level: str
    message: str
    rule_ids: list[str] = field(default_factory=list)


def _rules_for(text: str) -> list[str]:
    out = []
    for r in PORTING_RULES:
        pat = r.diag_pattern or r.source_pattern
        if pat and re.search(pat, text, re.IGNORECASE):
            out.append(r.id)
    return out


def parse_qcc_diagnostics(output: str) -> list[dict]:
    """Parse qcc (gcc) compiler diagnostics and GNU ld link errors into structured records."""
    items: list[dict] = []
    for m in DIAG_RE.finditer(output):
        msg = m.group("message").strip()
        items.append(
            asdict(
                CompilerDiagnostic(
                    file=m.group("file"),
                    line=int(m.group("line")),
                    col=int(m.group("col")),
                    level=m.group("level"),
                    message=msg,
                    rule_ids=_rules_for(m.group(0)),
                )
            )
        )
    for m in UNDEF_RE.finditer(output):
        msg = f"undefined reference to `{m.group('sym')}'"
        items.append(
            asdict(
                CompilerDiagnostic(
                    file=m.group("file").strip(),
                    line=int(m.group("line")) if m.group("line") else 0,
                    col=0,
                    level="linker error",
                    message=msg,
                    rule_ids=_rules_for(msg),
                )
            )
        )
    for m in CANNOT_FIND_RE.finditer(output):
        msg = f"cannot find -l{m.group('lib')}"
        items.append(
            asdict(
                CompilerDiagnostic(
                    file="ld", line=0, col=0, level="linker error", message=msg, rule_ids=_rules_for(msg)
                )
            )
        )
    return items


def _truncate(s: str) -> str:
    if len(s) <= MAX_OUTPUT_CHARS:
        return s
    return s[:MAX_OUTPUT_CHARS] + f"\n... [truncated {len(s) - MAX_OUTPUT_CHARS} chars]"


def sdp_env_script(cfg: QnxMcpConfig) -> Path:
    return cfg.sdp_dir / "qnxsdp-env.sh"


def run_in_sdp_env(
    cfg: QnxMcpConfig,
    command: str,
    cwd: Path | None = None,
    timeout_s: int | None = None,
    extra_env: dict | None = None,
) -> dict:
    """Run ``command`` in bash after sourcing ``qnxsdp-env.sh``.

    Output is captured (never forwarded to our stdout, which carries MCP JSON-RPC).
    """
    env_script = sdp_env_script(cfg)
    if not env_script.exists():
        return {
            "ok": False,
            "returncode": -1,
            "stdout": "",
            "stderr": (
                f"QNX SDP environment script not found at {env_script}. Install QNX SDP 8.0 "
                "(QNX Software Center) and set QNX_SDP_DIR to the directory containing qnxsdp-env.sh."
            ),
            "diagnostics": [],
            "porting_hints": [],
        }

    wrapped = f"source {shlex.quote(str(env_script))} >/dev/null 2>&1 && {command}"
    env = dict(os.environ)
    if extra_env:
        env.update(extra_env)
    timeout = timeout_s or cfg.command_timeout_s
    log.info("sdp run: %s (cwd=%s)", command, cwd)
    try:
        proc = subprocess.run(
            ["bash", "-c", wrapped],
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        return {
            "ok": False,
            "returncode": 124,
            "stdout": _truncate(out),
            "stderr": f"Command timed out after {timeout}s",
            "diagnostics": [],
            "porting_hints": [],
        }
    combined = proc.stdout + "\n" + proc.stderr
    diagnostics = parse_qcc_diagnostics(combined)
    return {
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout": _truncate(proc.stdout),
        "stderr": _truncate(proc.stderr),
        "diagnostics": diagnostics,
        "error_count": sum(1 for d in diagnostics if "error" in d["level"]),
        "warning_count": sum(1 for d in diagnostics if d["level"] == "warning"),
        "porting_hints": match_diagnostics(combined) if proc.returncode != 0 or diagnostics else [],
    }


def host_tool_check(cfg: QnxMcpConfig) -> dict:
    """Locate the key SDP 8.0 host tools and report qcc's configured targets."""
    tools = ["qcc", "q++", "mkqnximage", "traceprinter", "x86_64-pc-nto-qnx8.0.0-gcc"]
    script = "; ".join(f'printf "%s=%s\\n" {shlex.quote(t)} "$(command -v {shlex.quote(t)})"' for t in tools)
    script += (
        '; printf "QNX_HOST=%s\\nQNX_TARGET=%s\\n" "$QNX_HOST" "$QNX_TARGET"; echo __QCC_V__; qcc -V 2>&1 | head -n 40'
    )
    res = run_in_sdp_env(cfg, script, timeout_s=30)
    out = res.get("stdout", "")
    head, _, qcc_v = out.partition("__QCC_V__")
    found = {}
    for ln in head.splitlines():
        if "=" in ln:
            k, _, v = ln.partition("=")
            found[k.strip()] = v.strip() or None
    targets = sorted(set(re.findall(r"\bgcc_nto\w+", qcc_v)))
    return {
        "ok": res["ok"] and bool(found.get("qcc")),
        "env_script": str(sdp_env_script(cfg)),
        "qnx_host": found.pop("QNX_HOST", None),
        "qnx_target": found.pop("QNX_TARGET", None),
        "tools": found,
        "qcc_targets": targets,
        "qcc_version_output": qcc_v.strip()[:2000],
        "stderr": res.get("stderr", "")[:2000],
    }
