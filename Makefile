SHELL := /bin/bash
.DEFAULT_GOAL := help

# Prefer the repository virtualenv, otherwise the prepared shared interpreter.
PYTHON ?= $(shell test -x .venv/bin/python && echo .venv/bin/python || echo /home/Aria/Documents/projects/.orchestration/venv/bin/python)
PIP_CACHE ?= /home/Aria/Documents/projects/.orchestration/pip-cache
NPM_CACHE ?= /home/Aria/Documents/projects/.orchestration/npm-cache
HOST ?= 127.0.0.1
PORT ?= 8000
UVICORN := $(PYTHON) -m uvicorn

.PHONY: help install install-python install-web venv test test-python test-web lint typecheck run web-dev docker-up docker-down clean

help:
	@echo "Targets:"
	@echo "  make install     Create .venv (if missing), install Python + dashboard dependencies"
	@echo "  make test        Run the pytest suite and the Vitest suite"
	@echo "  make lint        Run ruff and the TypeScript type checker"
	@echo "  make typecheck   Run tsc --noEmit in web/"
	@echo "  make run         Start the API + dashboard on HOST:PORT (default 127.0.0.1:8000)"
	@echo "  make web-dev     Start the Vite dev server on port 5173"
	@echo "  make clean       Remove caches and build output (never .env or the database)"

install: install-python install-web

venv:
	@test -x .venv/bin/python || python3 -m venv .venv

install-python: venv
	PIP_CACHE_DIR=$(PIP_CACHE) .venv/bin/python -m pip install --upgrade pip
	PIP_CACHE_DIR=$(PIP_CACHE) .venv/bin/python -m pip install -e ".[dev]"

install-web:
	cd web && npm install --no-audit --no-fund --cache $(NPM_CACHE)
	cd web && npm run build

test: test-python test-web

test-python:
	$(PYTHON) -m pytest -q

test-web:
	cd web && npm run typecheck
	cd web && npm run test

lint:
	$(PYTHON) -m ruff check sentinel tests
	cd web && npm run typecheck

typecheck:
	cd web && npm run typecheck

run:
	$(UVICORN) sentinel.server.main:create_app --factory --host $(HOST) --port $(PORT) --no-access-log

web-dev:
	cd web && npm run dev

docker-up:
	docker compose up --build

docker-down:
	docker compose down -v

clean:
	rm -rf .pytest_cache .ruff_cache .coverage htmlcov web/dist web/coverage
	find . -name '__pycache__' -type d -prune -exec rm -rf {} +
