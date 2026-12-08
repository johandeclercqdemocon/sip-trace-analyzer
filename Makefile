.DEFAULT_GOAL := help
# Ports and other settings come from .env when it exists (see .env.example).
-include .env
WEB_PORT := $(or $(SIPTRACE_WEB_PORT),8080)
PY := .venv/bin/python
PIP := .venv/bin/pip

.PHONY: help setup doctor samples docs corpus up down logs load test lint fmt clean reset ps shell-db

help:  ## Show this help
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) \
		| awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

# Installed once, and again whenever requirements-dev.txt changes (e.g. after git pull).
VENV := .venv/.installed
$(VENV): requirements-dev.txt
	@test -x $(PY) || python3 -m venv .venv
	$(PIP) install -q -U pip
	$(PIP) install -q -r requirements-dev.txt
	@touch $@

setup:  ## First run: check this computer, then build and start everything
	@test -f .env || cp .env.example .env
	@./scripts/doctor.sh >/dev/null 2>&1 || { ./scripts/doctor.sh; \
		echo; echo "Fix the items marked FIX above, then run make setup again."; exit 1; }
	@$(MAKE) up
	@echo
	@echo "Open http://localhost:$(WEB_PORT)"
	@echo "For the CLI and test suite as well, run: make dev"

doctor:  ## Check Docker, ports and files; says how to fix what is wrong
	@./scripts/doctor.sh

dev: $(VENV)  ## Developer extras: virtualenv with the loaders, CLI and test suite
	@echo "Developer tools are ready in .venv (already up to date if nothing was installed)."
	@echo "Try: ./.venv/bin/python analyze.py tests/data/missing_ack.pcap   (make samples first)"

samples: $(VENV)  ## Write example captures with known faults to tests/data/ (try them first)
	@$(PY) -c "import sys; sys.path.insert(0, '.'); from tests import scenarios; \
		import os; paths = [os.path.relpath(s()[0]) for s in scenarios.ALL]; print('\n'.join(sorted(paths)))"
	@echo
	@echo "Drag any of these onto http://localhost:$(WEB_PORT), or run:"
	@echo "  ./.venv/bin/python analyze.py tests/data/missing_ack.pcap"

docs: $(VENV)  ## Regenerate docs/checks.md from the catalog and the code
	$(PY) scripts/gen-checks-doc.py

corpus:  ## Refresh the bundled RFC corpus from rfc-editor.org (needs network)
	./scripts/fetch-corpus.sh

up:  ## Build and start db, api and web (also: apply updates after git pull)
	docker compose up -d --build
	@echo "waiting for the api to become healthy…"
	@for i in $$(seq 1 30); do \
		[ "$$(docker inspect -f '{{.State.Health.Status}}' siptrace-api 2>/dev/null)" = healthy ] \
			&& { echo "ready: http://localhost:$(WEB_PORT)"; exit 0; }; sleep 2; done; \
		echo "the api did not become healthy within a minute; run 'make doctor', then 'make logs'" >&2; exit 1

down:  ## Stop the stack, keeping all data
	docker compose down

logs:  ## Follow the api logs
	docker compose logs -f api

load:  ## Rebuild the knowledge base inside the api container (safe to re-run)
	docker compose exec -T api python /app/ingest/load_rfcs.py
	docker compose exec -T api python /app/ingest/load_protocol.py
	docker compose exec -T api python /app/ingest/load_iana.py

test: $(VENV)  ## Run the analyser test suite
	$(PY) -m pytest tests/ -q

lint: $(VENV)  ## Check Python style and the frontend types
	$(PY) -m ruff check .
	cd web && npm run build >/dev/null && echo "web: typecheck + build ok"

fmt: $(VENV)  ## Apply the safe automatic fixes
	$(PY) -m ruff check --fix .

ps:  ## Show container status
	docker compose ps

shell-db:  ## Open psql against the knowledge base
	docker exec -it siptrace-db psql -U siptrace -d siptrace

clean:  ## Remove caches and generated test fixtures
	rm -rf .pytest_cache .ruff_cache tests/data
	find . -name __pycache__ -type d -not -path './.venv/*' -exec rm -rf {} + 2>/dev/null || true

reset:  ## Destroy the database and uploads, then rebuild from scratch
	docker compose down -v
	$(MAKE) up
