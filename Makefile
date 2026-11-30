# Local AI Cyberlab - common commands. Run 'make help'.
SHELL := /bin/bash
SCENARIO ?= suspicious-account
SEED ?= 20261116
START ?= 2026-11-16
DAYS ?= 7
PY := .venv/bin/python

.PHONY: help env preflight setup start stop status generate-data ingest ingest-all test test-unit test-integration e2e failure-tests offline-check smoke logs reset clean-all

help:
	@echo "make env             create .env (accept Splunk terms, random secrets); then pick your AI provider in it"
	@echo "make preflight       check host, Docker, Rosetta, ports and AI provider (read-only)"
	@echo "make setup           one-time setup: .env, certs, venv, images, start, generate data"
	@echo "make start | stop    start/stop the lab containers (data persists; Ollama untouched)"
	@echo "make status          container health, URLs and what is indexed"
	@echo "make generate-data   regenerate datasets  [SEED=$(SEED) START=$(START) DAYS=$(DAYS)]"
	@echo "make ingest          load one scenario     [SCENARIO=$(SCENARIO)]"
	@echo "make test            unit + integration tests"
	@echo "make smoke           quick end-to-end health check"
	@echo "make e2e             natural-language evaluation through Open WebUI [SUITE=main]"
	@echo "make failure-tests   stop/start lab services to test failure handling (restores them)"
	@echo "make offline-check   hop-by-hop connectivity check (run with Wi-Fi off)"
	@echo "make logs            follow container logs"
	@echo "make reset           DELETE all events in the cyberlab index (asks for confirmation)"

env:
	@./scripts/new-env.sh

preflight:
	@./scripts/preflight.sh

setup:
	@./scripts/setup.sh

start:
	@./scripts/start.sh

stop:
	@./scripts/stop.sh

status:
	@./scripts/status.sh

generate-data:
	python3 datasets/generate.py --scenario all --seed $(SEED) --start $(START) --days $(DAYS)

ingest:
	python3 scripts/ingest.py --scenario $(SCENARIO)

ingest-all:
	python3 scripts/ingest.py --scenario all --allow-mixed

test: test-unit test-integration

test-unit:
	$(PY) -m pytest -q -m "not integration"

test-integration:
	$(PY) -m pytest -q -m integration

smoke:
	$(PY) scripts/smoke-test.py

SUITE ?= main
e2e:
	$(PY) scripts/e2e_openwebui.py --suite $(SUITE) --scenario $(SCENARIO)

logs:
	docker compose logs -f --tail=100

reset:
	@./scripts/reset-lab.sh

failure-tests:
	$(PY) scripts/failure-tests.py

offline-check:
	$(PY) scripts/offline-check.py
