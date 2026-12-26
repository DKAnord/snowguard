.PHONY: setup lint audit test check demo clean

VENV := .venv
VENV_BIN := $(shell if [ -x .venv/bin/python ]; then realpath -s .venv/bin; elif [ -x ../copilot-office-skill-pack/.venv/bin/python ]; then realpath -s ../copilot-office-skill-pack/.venv/bin; else dirname "$$(command -v python3)"; fi)
PYTHON := $(shell if [ -x "$(VENV_BIN)/python" ]; then echo "$(VENV_BIN)/python"; else command -v python3; fi)
RUFF := $(shell if [ -x .venv/bin/ruff ]; then realpath -s .venv/bin/ruff; elif [ -x ../copilot-office-skill-pack/.venv/bin/ruff ]; then realpath -s ../copilot-office-skill-pack/.venv/bin/ruff; else command -v ruff; fi)
FALLBACK_SITE := $(shell if [ ! -x .venv/bin/python ]; then for d in ../copilot-office-skill-pack/.venv/lib/python*/site-packages; do [ -d "$$d" ] && realpath -s "$$d"; done | paste -sd: -; fi)
export PYTHONPATH := $(CURDIR)/src$(if $(FALLBACK_SITE),:$(FALLBACK_SITE))$(if $(PYTHONPATH),:$(PYTHONPATH))

setup:
	python3 -m venv $(VENV)
	$(VENV)/bin/pip install --upgrade pip
	$(VENV)/bin/pip install -e ".[dev]"

lint:
	$(RUFF) check src tests scripts

audit:
	$(PYTHON) scripts/audit_cleanroom.py

test:
	$(PYTHON) -m pytest -q -p no:cacheprovider

check: lint audit test

demo:
	$(PYTHON) -m snowguard demo

clean:
	rm -rf output/ .pytest_cache/ .ruff_cache/ build/ dist/ src/*.egg-info
