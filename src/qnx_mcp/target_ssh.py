"""SSH/SCP transport and native QNX 8.0 target introspection parsers.

Parsers here are pure functions (unit-tested without a target):
``parse_pidin_output``, ``parse_slog2info_output``, ``parse_uname``,
``parse_df_output`` and ``parse_ifconfig_output``.

Safety rules applied to everything sent to the target:
* remote paths are built only from the validated ``remote_workdir`` plus a
  sanitised file name;
* every argument is ``shlex.quote``d, NUL bytes are rejected;
* timeouts are clamped, stdin is never inherited (it carries MCP JSON-RPC).
"""

from __future__ import annotations

import logging
import re
import shlex
import subprocess
from pathlib import Path

from .config import QnxMcpConfig
from .elf_check import verify_qnx_binary

log = logging.getLogger("qnx_mcp.target")

MAX_TIMEOUT_S = 600
MAX_ARGS = 64
MAX_ARG_LEN = 4096
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]")


class UnsafeArgument(ValueError):
    pass


def clamp_timeout(t: int | float, lo: int = 1, hi: int = MAX_TIMEOUT_S) -> int:
    return int(max(lo, min(hi, t)))


def safe_remote_name(name: str) -> str:
    """Reduce a local file name to a conservative remote file name."""
    cleaned = _SAFE_NAME.sub("_", Path(name).name).lstrip(".-")
    if not cleaned:
        raise UnsafeArgument(f"cannot derive a safe remote file name from {name!r}")
    return cleaned[:128]


def quote_args(args: list[str] | None) -> str:
    args = list(args or [])
    if len(args) > MAX_ARGS:
        raise UnsafeArgument(f"too many arguments ({len(args)} > {MAX_ARGS})")
    for a in args:
        if not isinstance(a, str):
            raise UnsafeArgument("arguments must be strings")
        if "\x00" in a or len(a) > MAX_ARG_LEN:
            raise UnsafeArgument("argument contains NUL or is too long")
    return " ".join(shlex.quote(a) for a in args)


SSH_KEY_HINT = "the guest only trusts the key the bootstrap created; set QNX_SSH_KEY=~/.ssh/qnxvm_ed25519"


def ssh_auth_hint(cfg: QnxMcpConfig, stderr: str) -> str | None:
    """Actionable hint when the guest rejected our key (as opposed to being down or unbooted)."""
    if "Permission denied (publickey" not in stderr:
        return None
    state = "" if cfg.ssh_key.is_file() else ", which does not exist"
    return f"{SSH_KEY_HINT} (this server used {cfg.ssh_key}{state})"


def _common_opts(cfg: QnxMcpConfig) -> list[str]:
    opts = [
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "LogLevel=ERROR",
        "-o",
        "ConnectTimeout=5",
        "-o",
        "BatchMode=yes",
        "-o",
        "ServerAliveInterval=5",
        "-o",
        "ServerAliveCountMax=3",
    ]
    if cfg.ssh_key.exists():
        opts += ["-i", str(cfg.ssh_key)]
    return opts


def _ssh_base_args(cfg: QnxMcpConfig) -> list[str]:
    return ["ssh", "-p", str(cfg.target_port), *_common_opts(cfg), f"{cfg.target_user}@{cfg.target_host}"]


def _result(proc: subprocess.CompletedProcess) -> dict:
    return {"ok": proc.returncode == 0, "returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}


def ssh_exec(cfg: QnxMcpConfig, remote_cmd: str, timeout_s: int = 15) -> dict:
    """Run a shell command on the QNX target. ``returncode`` 255 means an SSH transport failure."""
    if "\x00" in remote_cmd:
        raise UnsafeArgument("remote command contains NUL byte")
    cmd = [*_ssh_base_args(cfg), remote_cmd]
    timeout_s = clamp_timeout(timeout_s)
    log.info("ssh %s: %s", cfg.endpoint, remote_cmd)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, stdin=subprocess.DEVNULL)
        res = _result(proc)
        res["transport_error"] = proc.returncode == 255
        return res
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        return {
            "ok": False,
            "returncode": 124,
            "stdout": out,
            "stderr": f"SSH command timed out after {timeout_s}s",
            "timed_out": True,
        }
    except FileNotFoundError:
        return {
            "ok": False,
            "returncode": -1,
            "stdout": "",
            "stderr": "ssh binary not found on host",
            "transport_error": True,
        }


def scp_upload(cfg: QnxMcpConfig, local_path: Path, remote_path: str, timeout_s: int = 30) -> dict:
    """Upload a file. Tries scp, then falls back to ``ssh 'cat > file'`` (works without sftp-server)."""
    cmd = [
        "scp",
        "-q",
        "-P",
        str(cfg.target_port),
        *_common_opts(cfg),
        str(local_path),
        f"{cfg.target_user}@{cfg.target_host}:{remote_path}",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, stdin=subprocess.DEVNULL)
        if proc.returncode == 0:
            return dict(_result(proc), method="scp")
        scp_err = proc.stderr
    except subprocess.TimeoutExpired:
        return {"ok": False, "returncode": 124, "stdout": "", "stderr": f"SCP timed out after {timeout_s}s"}
    except FileNotFoundError:
        scp_err = "scp not found"
    # Fallback: stream over ssh stdin.
    try:
        with open(local_path, "rb") as fh:
            proc = subprocess.run(
                [*_ssh_base_args(cfg), f"cat > {shlex.quote(remote_path)}"],
                stdin=fh,
                capture_output=True,
                timeout=timeout_s,
            )
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": proc.stdout.decode(errors="replace"),
            "stderr": proc.stderr.decode(errors="replace") or scp_err,
            "method": "ssh-cat",
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "returncode": 124, "stdout": "", "stderr": f"upload timed out after {timeout_s}s"}


def ssh_download(cfg: QnxMcpConfig, remote_path: str, local_path: Path, timeout_s: int = 60) -> dict:
    """Binary-safe download via ``ssh cat`` (no sftp-server dependency)."""
    try:
        with open(local_path, "wb") as fh:
            proc = subprocess.run(
                [*_ssh_base_args(cfg), f"cat {shlex.quote(remote_path)}"],
                stdout=fh,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                timeout=timeout_s,
            )
        size = local_path.stat().st_size
        return {
            "ok": proc.returncode == 0 and size > 0,
            "returncode": proc.returncode,
            "bytes": size,
            "stderr": proc.stderr.decode(errors="replace"),
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "returncode": 124, "bytes": 0, "stderr": f"download timed out after {timeout_s}s"}


# --------------------------------------------------------------------------- parsers

_POLICY = {"f": "FIFO", "r": "RR", "o": "OTHER", "s": "SPORADIC"}

#: Columns: pid, tid, process name, thread name, priority+policy, state, last CPU, blocked-on; then
#: ``%i`` prints the runmask and inherit mask on two tab-indented lines under each thread.
PIDIN_FORMAT = "%a %b %N %h %p %J %l %B %i"
#: pidin prints this as the last CPU of a thread that has no last CPU recorded.
_PIDIN_NO_CPU = 65535
_PIDIN_MASK_RE = re.compile(r"^\s*(Runmask|Inherit Mask)\s*:\s*(0x[0-9a-fA-F]+)\s*$")
_PIDIN_PRIO_RE = re.compile(r"^(?P<num>\d+)(?P<pol>[a-zA-Z]?)$")


def _mask_cpus(mask: str) -> list[int]:
    v = int(mask, 16)
    return [cpu for cpu in range(v.bit_length()) if v >> cpu & 1]


def _pidin_row(pid: str, tid: str, name: str, thread: str | None, prio: str, state: str, cpu, blocked: str) -> dict:
    m = _PIDIN_PRIO_RE.match(prio)
    letter = m.group("pol").lower()
    return {
        "pid": int(pid),
        "tid": int(tid),
        "name": name,
        "thread_name": thread or None,
        "priority": prio,
        "priority_num": int(m.group("num")),
        "policy": _POLICY.get(letter, letter or None),
        "state": state,
        "last_cpu": cpu,
        "blocked_on": (blocked or "").strip(),
        "runmask": None,
        "inherit_mask": None,
        "runmask_cpus": None,
    }


def _parse_pidin_columns(lines: list[str], header: str) -> list[dict]:
    """Rows of ``pidin -F PIDIN_FORMAT``, split at the header's column positions.

    Process and thread names may contain spaces (``io-sock main``), so the text columns are cut where the
    header puts them; numeric columns are right-aligned. A row that is shifted (e.g. a pid wider than the
    header) is re-aligned on the end of its tid; if the cut does not land on a priority, the row is parsed
    from the right instead.
    """
    tid_end = header.index("tid") + 3
    name_at = header.index("name")
    thread_at = header.index("thread name")
    prio_end = header.index("prio") + 4
    rows: list[dict] = []
    for line in lines:
        mm = _PIDIN_MASK_RE.match(line)
        if mm:
            if rows:
                key = "runmask" if mm.group(1) == "Runmask" else "inherit_mask"
                rows[-1][key] = mm.group(2)
                if key == "runmask":
                    rows[-1]["runmask_cpus"] = _mask_cpus(mm.group(2))
            continue
        head = re.match(r"^\s*(\d+)\s+(\d+)(?=\s)", line)
        if not head:
            continue
        shift = head.end() - tid_end
        name = line[name_at + shift : thread_at + shift].strip()
        cut = line[thread_at + shift : prio_end + shift]
        tail = line[prio_end + shift :]
        pm = re.match(r"^(?P<thread>.*?)\s*(?P<prio>\d+[a-zA-Z]?)$", cut.rstrip())
        rest = re.match(r"^\s+(?P<state>\S+)\s+(?P<cpu>\d+)(?:\s+(?P<blocked>.*?))?\s*$", tail)
        if not (pm and rest and line[thread_at + shift - 1 : thread_at + shift] in (" ", "")):
            # Fallback: anchor on "<prio> <STATE> <cpu>" from the right of the name columns.
            fm = re.match(
                r"^\s*\d+\s+\d+\s(?P<names>.*?)\s+(?P<prio>\d+[a-zA-Z]?)\s+(?P<state>\S+)\s+(?P<cpu>\d+)"
                r"(?:\s+(?P<blocked>.*?))?\s*$",
                line,
            )
            if not fm:
                continue
            names = fm.group("names").strip()
            name, _, thread = names.partition("  ")
            pm, rest = fm, fm
            thread = thread.strip()
        else:
            thread = pm.group("thread").strip()
        cpu = int(rest.group("cpu"))
        rows.append(
            _pidin_row(
                head.group(1),
                head.group(2),
                name,
                thread,
                pm.group("prio"),
                rest.group("state"),
                None if cpu >= _PIDIN_NO_CPU else cpu,
                rest.group("blocked") or "",
            )
        )
    return rows


def parse_pidin_output(raw: str) -> list[dict]:
    """Parse ``pidin -F PIDIN_FORMAT`` (thread name, last CPU, runmask) or the older ``'%a %b %N %p %J %B'``.

    Fields the older layout does not print (``thread_name``, ``last_cpu``, ``runmask``...) are None.
    """
    lines = raw.splitlines()
    header = next((ln for ln in lines if ln.strip().lower().startswith("pid ")), "")
    if "thread name" in header and "prio" in header:
        return _parse_pidin_columns(lines, header)
    rows: list[dict] = []
    for line in lines:
        s = line.strip()
        if not s or s.lower().startswith("pid "):
            continue
        m = re.match(r"^(\d+)\s+(\d+)\s+(\S+)\s+(\d+[a-zA-Z]?)\s+(\S+)(?:\s+(.*))?$", s)
        if not m:
            continue
        rows.append(_pidin_row(m.group(1), m.group(2), m.group(3), None, m.group(4), m.group(5), None, m.group(6)))
    return rows


def summarize_threads(rows: list[dict]) -> dict:
    states: dict[str, int] = {}
    for r in rows:
        states[r["state"]] = states.get(r["state"], 0) + 1
    return {
        "thread_count": len(rows),
        "process_count": len({r["pid"] for r in rows}),
        "states": dict(sorted(states.items(), key=lambda kv: -kv[1])),
    }


SLOG2_SEVERITIES = ["SHUTDOWN", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG1", "DEBUG2"]
_SEV = "|".join(SLOG2_SEVERITIES)
#: ``slog2info -S`` prints the severity as ``SLOG2_<LEVEL>`` after the code; plain ``slog2info`` prints none.
#: A bare level word before the code is accepted too (older/synthetic layout).
SLOG2INFO_CMD = "slog2info -S"
_SLOG2_RE = re.compile(
    r"^(?P<ts>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+)?\d{1,2}:\d{2}:\d{2}(?:\.\d+)?)\s+"
    r"(?P<set>\S+?)\.(?P<pid>\d+)\s+"
    r"(?P<buf>\S+?)(?:\*|\.{2,})?\s*"
    rf"(?:(?P<sev>{_SEV})\s+)?"
    r"(?P<code>\d+)"
    rf"(?:\s+SLOG2_(?P<sev_s>{_SEV})\b)?"
    r"(?:\s+(?P<msg>.*))?$"
)


def parse_slog2info_output(raw: str) -> list[dict]:
    """Parse ``slog2info -S`` output into {timestamp, buffer_set, pid, buffer, severity, code, message}.

    ``severity`` is None only for a line printed without one (``slog2info`` run without ``-S``).

    Lines that do not match the documented layout are kept as ``{"raw": ..., "parsed": False}``;
    indented continuation lines are appended to the previous entry's message.
    """
    entries: list[dict] = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        m = _SLOG2_RE.match(line.strip())
        if m:
            sev = m.group("sev_s") or m.group("sev")
            entries.append(
                {
                    "timestamp": m.group("ts"),
                    "buffer_set": m.group("set"),
                    "pid": int(m.group("pid")),
                    "buffer": m.group("buf"),
                    "severity": sev,
                    "severity_level": SLOG2_SEVERITIES.index(sev) if sev else None,
                    "code": int(m.group("code")),
                    "message": (m.group("msg") or "").strip(),
                    "parsed": True,
                }
            )
        elif line[:1].isspace() and entries and entries[-1].get("parsed"):
            entries[-1]["message"] += "\n" + line.strip()
        else:
            entries.append({"raw": line.rstrip(), "parsed": False})
    return entries


def parse_uname(raw: str) -> dict:
    """Parse ``uname -a`` (QNX: 'QNX <node> 8.0.0 <date> x86pc x86_64')."""
    toks = raw.strip().split()
    out = {"raw": raw.strip()}
    if len(toks) >= 3:
        out.update(sysname=toks[0], nodename=toks[1], release=toks[2])
    if len(toks) >= 4:
        out["version"] = toks[3]
    if len(toks) >= 5:
        out["machine"] = toks[-1] if len(toks) >= 6 else toks[4]
    out["is_qnx8"] = out.get("sysname") == "QNX" and str(out.get("release", "")).startswith("8.")
    return out


def parse_df_output(raw: str) -> list[dict]:
    rows = []
    for line in raw.splitlines():
        toks = line.split()
        if not toks or toks[0].lower().startswith("filesystem"):
            continue
        pct_idx = next((i for i, t in enumerate(toks) if re.fullmatch(r"\d+%", t)), None)
        if pct_idx is None or pct_idx < 3:
            continue
        rows.append(
            {
                "filesystem": toks[0],
                "size": toks[pct_idx - 3],
                "used": toks[pct_idx - 2],
                "available": toks[pct_idx - 1],
                "use_percent": int(toks[pct_idx].rstrip("%")),
                "mounted_on": toks[-1] if len(toks) > pct_idx + 1 else None,
            }
        )
    return rows


def parse_ifconfig_output(raw: str) -> list[dict]:
    """Parse FreeBSD-style ``ifconfig`` output produced by QNX 8.0 io-sock."""
    ifaces: list[dict] = []
    cur: dict | None = None
    for line in raw.splitlines():
        hm = re.match(r"^(?P<name>[A-Za-z][\w.]*):\s+flags=\w+<(?P<flags>[^>]*)>(?:.*?\bmtu\s+(?P<mtu>\d+))?", line)
        if hm:
            cur = {
                "name": hm.group("name"),
                "flags": [f for f in hm.group("flags").split(",") if f],
                "mtu": int(hm.group("mtu")) if hm.group("mtu") else None,
                "inet": [],
                "inet6": [],
                "ether": None,
                "status": None,
            }
            cur["up"] = "UP" in cur["flags"]
            ifaces.append(cur)
            continue
        if cur is None or not line[:1].isspace():
            continue
        s = line.strip()
        m = re.match(r"^inet\s+(\S+)(?:\s+netmask\s+(\S+))?(?:\s+broadcast\s+(\S+))?", s)
        if m:
            cur["inet"].append({"addr": m.group(1), "netmask": m.group(2), "broadcast": m.group(3)})
            continue
        m = re.match(r"^inet6\s+(\S+)", s)
        if m:
            cur["inet6"].append(m.group(1))
            continue
        m = re.match(r"^(?:ether|address:)\s+(\S+)", s)
        if m:
            cur["ether"] = m.group(1)
            continue
        m = re.match(r"^status:\s+(.+)$", s)
        if m:
            cur["status"] = m.group(1).strip()
            continue
        m = re.match(r"^media:\s+(.+)$", s)
        if m:
            cur["media"] = m.group(1).strip()
    return ifaces


def split_sections(raw: str, marker_prefix: str = "__QNXMCP_") -> dict[str, str]:
    """Split output of a multi-command probe delimited by ``__QNXMCP_<NAME>__`` lines."""
    sections: dict[str, list[str]] = {}
    cur = None
    pat = re.compile(rf"^{re.escape(marker_prefix)}(\w+?)__\s*$")
    for line in raw.splitlines():
        m = pat.match(line.strip())
        if m:
            cur = m.group(1)
            sections[cur] = []
        elif cur is not None:
            sections[cur].append(line)
    return {k: "\n".join(v).strip("\n") for k, v in sections.items()}


# --------------------------------------------------------------------------- deploy


def deploy_and_run_binary(
    cfg: QnxMcpConfig,
    local_binary: Path,
    args: list[str] | None = None,
    timeout_s: int = 15,
    background: bool = False,
    verify_elf: bool = True,
) -> dict:
    """Verify, upload, chmod and run a QNX binary on the target.

    With ``background=True`` the program is started detached (output to
    ``<remote_workdir>/<name>.out``) and its PID is returned, so it can be
    observed live with ``qnx_inspect_pidin``.
    """
    local_binary = Path(local_binary).expanduser()
    if not local_binary.is_file():
        return {"ok": False, "stage": "local", "error": f"Local binary not found: {local_binary}"}
    try:
        arg_str = quote_args(args)
        name = safe_remote_name(local_binary.name)
    except UnsafeArgument as exc:
        return {"ok": False, "stage": "validate", "error": str(exc)}

    elf = None
    if verify_elf:
        elf = verify_qnx_binary(local_binary, cfg.default_arch)
        if not elf["ok"]:
            return {"ok": False, "stage": "elf_check", "error": elf["reason"], "elf": elf.get("elf")}

    remote_dir = cfg.remote_workdir
    remote_bin = f"{remote_dir}/{name}"
    qdir, qbin = shlex.quote(remote_dir), shlex.quote(remote_bin)

    prep = ssh_exec(cfg, f"mkdir -p {qdir}")
    if not prep["ok"]:
        return {"ok": False, "stage": "mkdir", **prep}

    up = scp_upload(cfg, local_binary, remote_bin)
    if not up["ok"]:
        return {"ok": False, "stage": "upload", **up}

    base = {"remote_binary": remote_bin, "upload_method": up.get("method"), "elf_check": elf}
    timeout_s = clamp_timeout(timeout_s)

    if background:
        out_file = shlex.quote(f"{remote_bin}.out")
        cmd = (
            f"chmod +x {qbin} && cd {qdir} || exit 1; "
            f"{qbin} {arg_str} </dev/null >{out_file} 2>&1 & echo __QNXMCP_PID__=$!"
        )
        res = ssh_exec(cfg, cmd, timeout_s=15)
        m = re.search(r"__QNXMCP_PID__=(\d+)", res.get("stdout", ""))
        return {
            **base,
            "stage": "spawn",
            **res,
            "background": True,
            "pid": int(m.group(1)) if m else None,
            "output_file": f"{remote_bin}.out",
            "ok": res["ok"] and m is not None,
        }

    res = ssh_exec(cfg, f"chmod +x {qbin} && cd {qdir} && {qbin} {arg_str}".rstrip(), timeout_s=timeout_s)
    out = {**base, "stage": "exec", **res}
    if res.get("timed_out"):
        cleanup = ssh_exec(cfg, f"slay -f {shlex.quote(name)} 2>/dev/null; true", timeout_s=10)
        out["cleanup"] = "slay sent" if cleanup["ok"] else cleanup.get("stderr")
    return out


def fetch_background_output(cfg: QnxMcpConfig, remote_bin: str) -> dict:
    if not remote_bin.startswith(cfg.remote_workdir + "/"):
        raise UnsafeArgument("output path outside remote_workdir")
    return ssh_exec(cfg, f"cat {shlex.quote(remote_bin + '.out')}")
