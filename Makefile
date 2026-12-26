.PHONY: setup lint audit test check demo clean

VENV := .venv
PYTHON ?= $(shell if [ -x $(VENV)/bin/python ]; then echo $(VENV)/bin/python; else command -v python3; fi)
RUFF ?= $(shell if [ -x $(VENV)/bin/ruff ]; then echo $(VENV)/bin/ruff; else command -v ruff; fi)
export PYTHONPATH := $(CURDIR)/src$(if $(PYTHONPATH),:$(PYTHONPATH))

setup:
	python3 -m venv $(VENV)
	$(VENV)/bin/pip install --upgrade pip
	$(VENV)/bin/pip install -e ".[dev]"

lint:
	$(RUFF) check src tests scripts

audit:
	$(PYTHON) scripts/check_limits.py

test:
	$(PYTHON) -m pytest -q -p no:cacheprovider

check: lint audit test

demo:
	$(PYTHON) -m snowguard demo

clean:
	rm -rf output/ .pytest_cache/ .ruff_cache/ build/ dist/ src/*.egg-info
