.PHONY: install lint format type test check import-ban timeline run vendor-core up down all

install:
	poetry install

lint:
	poetry run ruff check src tests

format:
	poetry run ruff format src tests

type:
	poetry run mypy src/autopsy/domain

test:
	poetry run pytest

import-ban:
	poetry run python scripts/check_import_ban.py

# Regenerate the git-derived timeline (docs/TIMELINE.md + docs/timeline.json) — the researcher hub's
# "keeps state-of-the-art updated" mechanism. Re-derives from `git log` on every run.
timeline:
	python scripts/gen_timeline.py

# Everything CI runs.
check: lint type import-ban test

# Run the API standalone (with web UI) on :8099 — same port the docker stack publishes.
# Jobs need a runner: `poetry run autopsy runner` in another shell (Postgres job store), or use `make up`.
run:
	poetry run uvicorn autopsy.api:create_app --factory --reload --port 8099

# Vendor the sibling vmctl-core checkout into the image build context (see docker/vendor-core.sh).
# The Compose context is this directory, so the sibling has to be copied in first.
vendor-core:
	./docker/vendor-core.sh

# The full stack: db (Postgres) + api + runner. Deep-read/RE side-cars are profile-gated —
# add `--profile re --profile sidecars` for the decompilers.
up: vendor-core
	docker compose up --build

down:
	docker compose down

all: install check
