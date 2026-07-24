<!--
  Thanks for contributing to artwork-autopsy. Fill in the summary, then complete the checklist that
  applies. Keep commits in logical chunks with conventional-commit subjects (feat:/fix:/docs:).
-->

## What this changes

<!-- One or two sentences. Link the issue it closes (e.g. "Closes #123"). -->

## Type of change

- [ ] New runtime module (catalog entry, optionally a deep-reader + side-car)
- [ ] Bug fix
- [ ] Docs
- [ ] Other (describe below)

---

## Runtime-module checklist (complete if this adds/changes a module)

- [ ] Catalog entry added/updated under `modules:` in `src/autopsy/runtime/runtime-catalog.yaml`.
- [ ] `id` is a stable lowercase dispatch key; `aliases` cover what a curator/KB might declare.
- [ ] Detection cites **real bytes** (magic offsets / container 4ccs / PUIDs) — parse, never execute.
- [ ] `era_os_hint.base_vm` is set (concrete class, or `any` / `any-browser` for OS-agnostic runtimes).
- [ ] `env_recipe` is ordered host → guest → network and **modifies the environment, not the art**.
- [ ] `fidelity_notes` + `known_endpoints` capture identity-defining risks and dead servers.
- [ ] (If a deep-reader) implements the `DeepReader` contract **and degrades to a flagged note** when
      the side-car is absent (no exception into the pipeline).
- [ ] (If a side-car) `docker/<runtime>-deep-read.Dockerfile` + `docker-compose.yml` wiring +
      `SidecarSettings.<runtime>_deep_read_container` + routing in
      `build_routing_deep_reader_from_settings`.
- [ ] Followed [`docs/CONTRIBUTING-MODULES.md`](docs/CONTRIBUTING-MODULES.md).

## Tests

- [ ] Detection/dispatch assertion added (mirror `tests/test_detect_runtime.py` /
      `tests/test_runtime_modules.py`).
- [ ] (If a deep-reader) degrade-to-flagged-note **and** parse-path tests added (mirror
      `tests/test_director_deep_reader.py`).

## Gates

- [ ] `make check` is green locally (ruff + mypy on `domain/` + import-ban + full pytest).
- [ ] No `pydantic_ai` imported outside `src/autopsy/reason/` (the import-ban).
- [ ] No secrets committed (env/files only).
