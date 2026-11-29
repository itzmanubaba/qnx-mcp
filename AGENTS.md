# Working on qnx-mcp

Run `make check` before calling anything done (ruff lint + format, shellcheck, pytest; CI runs the same).
With the QNX VM up, also run `make live` and quote its results. Never write QNX output by hand.

When you fix a mistake, add a check that would have caught it (a test in `tests/`, usually
`tests/test_repo_invariants.py`, or a ruff rule in `pyproject.toml`) rather than adding prose here.

Judgment calls no linter can make:
- Advice and KB rules must be correct for QNX OS 8.0 specifically (APS is gone; io-sock needs `-lsocket`).
- Never report timing, latency or throughput figures (QNX non-commercial license: no benchmarks).
- The server's stdout is the MCP stdio transport; log to stderr.
- Write only inside the target's `/data/qnx-mcp`; other projects share the VM.
