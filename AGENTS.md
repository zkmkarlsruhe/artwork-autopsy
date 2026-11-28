# AGENTS.md: artwork-autopsy

Engineering rules for all vmctl repos: https://docs.vmctl.org/contributing/engineering/
(source: `vmctl-docs/contributing/engineering.md`). They apply here in full: size limits,
structure, code style, tests, workflow. This file adds only what is specific to this repo.

Conservation pipeline: bundle in, conservation report out. Ports-and-adapters layout.

## Gate

Run before every push. These are the commands of the CI `check` job; the pipeline is the authority.

```sh
poetry check --lock
poetry install --no-interaction --extras drive
poetry run python scripts/check_import_ban.py
poetry run ruff check src tests
poetry run mypy src/autopsy/domain src/autopsy/ai src/autopsy/readers
poetry run pytest
python3 scripts/check_sizes.py
```

## Repo specifics

- `docs/ENGINEERING.md` is this repo's architecture charter (hexagonal, framework isolation). It refines the shared rules; where it is more specific, it wins.
- `domain/` imports no framework or adapter. It reads the unpacked workspace only through
  `domain/workspace.py`, never writes, and never touches the network. Concrete libraries belong to their adapters.
  `scripts/check_import_ban.py` and ruff `TID251` enforce the import boundaries.
- A new runtime is catalog data in `src/autopsy/runtime/runtime-catalog.yaml` first, code only if a deep-reader is needed (see `docs/CONTRIBUTING-MODULES.md`).
- Side-car tests carry the `integration` marker; the default `pytest` run stays without them.
- Bench or test runs against the LLM gateway use rationed tokens: none without explicit approval.
