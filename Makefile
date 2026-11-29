PY ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

.PHONY: check lint test live

check: lint test

lint:
	$(PY) -m ruff check src tests scripts
	$(PY) -m ruff format --check src tests scripts
	shellcheck scripts/*.sh

test:
	$(PY) -m pytest -q

live:
	$(PY) scripts/verify_live_mcp.py
	$(PY) scripts/demo_port_loop.py
