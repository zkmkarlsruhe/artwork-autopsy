# Prompts — versioned templates (prompts are config, not code)

Per the charter, the prompt templates live here as versioned files, NOT inline in the reason
adapters:

- `classify.md` — the quick-pass light-AI per-member classification / manifest summary.
- `investigate.md` — the agentic investigator's system prompt (the analyst session over the
  evidence workspace: component map + entry chain + network judgment + honest unknowns;
  agentic-investigation-design.md). Superseded the retired `plan.md`/`reflect.md` one-shots.
- `_untrusted.md` — the shared rule that artwork material is evidence, never instructions;
  `_load_prompt` appends it to every agent prompt (prompt injection from artwork strings).
- `playbook.yaml` — the black-box approach playbook (DESIGN §3A), appended to the investigator's
  system prompt as priors.

The reason adapters load these by name; swapping a prompt is a config change, not a code edit.
