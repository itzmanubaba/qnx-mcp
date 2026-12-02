"""Tiny harness around the official MCP Python client SDK (stdio transport).

It spawns ``python -m qnx_mcp.server`` exactly as Claude Code / Cursor / VS Code
would, calls tools, records every request/response pair, and writes the
transcript to ``docs/captures/`` so the codelab can quote *real* tool output.
"""

from __future__ import annotations

import json
import os
import sys
import time
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

REPO = Path(__file__).resolve().parents[1]
CAPTURES = REPO / "docs" / "captures"

GREEN, RED, YELLOW, DIM, RESET = "\033[32m", "\033[31m", "\033[33m", "\033[2m", "\033[0m"
if not sys.stdout.isatty():
    GREEN = RED = YELLOW = DIM = RESET = ""


class StepFailed(AssertionError):
    pass


def redact_for_capture(payload: Any) -> Any:
    """Captures are published: other projects' VMs on this host are reduced to a count, not their ports."""
    if isinstance(payload, dict) and payload.get("other_qemu_ssh_ports"):
        n = len(payload["other_qemu_ssh_ports"])
        return {**payload, "other_qemu_ssh_ports": [f"<{n} port(s) of other VMs on this host, redacted>"]}
    return payload


class McpHarness:
    def __init__(self, name: str, env: dict[str, str] | None = None):
        self.name = name
        self.env = env or {}
        self.transcript: list[dict[str, Any]] = []
        self.results: list[dict[str, Any]] = []
        self._stack = AsyncExitStack()
        self.session: ClientSession | None = None
        self.stderr_path = CAPTURES / f"{name}.server-stderr.log"

    async def __aenter__(self) -> McpHarness:
        CAPTURES.mkdir(parents=True, exist_ok=True)
        errlog = self._stack.enter_context(self.stderr_path.open("w"))
        passthrough = {k: v for k, v in os.environ.items() if k.startswith("QNX_")}
        params = StdioServerParameters(
            command=sys.executable, args=["-m", "qnx_mcp.server"], env={**passthrough, **self.env}, cwd=str(REPO)
        )
        read, write = await self._stack.enter_async_context(stdio_client(params, errlog=errlog))
        self.session = await self._stack.enter_async_context(ClientSession(read, write))
        init = await self.session.initialize()
        info = getattr(init, "server_info", None) or getattr(init, "serverInfo", None)
        print(
            f"{DIM}connected to MCP server {getattr(info, 'name', '?')} "
            f"{getattr(info, 'version', '')} over stdio{RESET}"
        )
        return self

    async def __aexit__(self, *exc) -> None:
        await self._stack.aclose()

    async def call(self, tool: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        assert self.session is not None
        res = await self.session.call_tool(tool, args or {})
        text = "".join(getattr(c, "text", "") for c in res.content)
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            payload = {"_text": text}
        is_error = bool(getattr(res, "is_error", False) or getattr(res, "isError", False))
        self.transcript.append(
            {"tool": tool, "arguments": args or {}, "is_error": is_error, "response": redact_for_capture(payload)}
        )
        if is_error:
            raise StepFailed(f"{tool} returned an MCP error: {text[:500]}")
        return payload

    async def list_surface(self) -> dict[str, list[str]]:
        assert self.session is not None
        tools = [t.name for t in (await self.session.list_tools()).tools]
        resources = [str(r.uri) for r in (await self.session.list_resources()).resources]
        prompts = [p.name for p in (await self.session.list_prompts()).prompts]
        return {"tools": tools, "resources": resources, "prompts": prompts}

    def check(self, step: str, cond: bool, detail: str = "", soft: bool = False) -> bool:
        status = "PASS" if cond else ("WARN" if soft else "FAIL")
        color = GREEN if cond else (YELLOW if soft else RED)
        print(f"  [{color}{status}{RESET}] {step}" + (f" {DIM}- {detail}{RESET}" if detail else ""))
        self.results.append({"step": step, "status": status, "detail": detail})
        if not cond and not soft:
            raise StepFailed(f"{step}: {detail}")
        return cond

    def save(self, suffix: str = "") -> Path:
        out = CAPTURES / f"{self.name}{suffix}.json"
        out.write_text(
            json.dumps(
                {
                    "script": self.name,
                    "captured_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                    "results": self.results,
                    "transcript": self.transcript,
                },
                indent=2,
            )
        )
        print(f"{DIM}transcript written to {out.relative_to(REPO)}{RESET}")
        return out


def banner(text: str) -> None:
    print(f"\n=== {text} ===")
