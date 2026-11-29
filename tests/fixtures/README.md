# Parser fixtures

These are **synthetic** samples modelled on the documented output formats of QNX OS 8.0
`traceprinter`, `slog2info`, `ifconfig` (io-sock) and `pidin`. They exist so that the unit
suite runs in any CI without a QNX target.

`scripts/verify_live_mcp.py --save-fixtures` writes **real** raw captures from a live QNX 8.0
QEMU target into `tests/fixtures/live/`; `tests/test_live_fixtures.py` then runs the same parsers
against them automatically (those tests are skipped when the directory is empty).
