# artwork-autopsy — evaluation record

The durable evaluation record for the analysis stage. Previously this lived only on a throwaway
bench VM; it is committed here so a model-stack decision can be reconstructed later.

> INTERNAL: the artifacts below name real works from the conservation corpus (museum acquisitions
> and public GitHub works). Anonymise museum works before any PUBLIC mirror — keep only technical
> findings for public deliverables.

## Files

- `EVAL.md` — the scored run write-up (KNOWN + BLIND sets, + the EU-sovereign model matrix).
- `analyze_context.py` — the helper used to pull per-job context/turn stats from the job store.

(Internal job-id → bundle maps are kept out of the public record; museum-acquisition works in
`EVAL.md` are anonymised to a technical descriptor, already-public works are named.)

## Current validation status (2026-07-24)

- **Stack:** all-OVH EU-sovereign — explore `zkm/ovh-max`, finalize `zkm/ovh-reason`,
  fast `zkm/ovh-mistral` — via the ZKM LiteLLM gateway. Correct, GDPR-clean, cost-predictable.
- **KNOWN corpus: 10/11 PASS** (entry point + runtime correct) across Java/QuickTime, Flash,
  Director/Shockwave, Classic-Mac, Win32/OpenGL, web/Java, browser-extension.
- **Both prior failures resolved:** the installer-trap is now caught by the preflight scope gate
  (asks the researcher instead of analysing the runtime installer); the finalize rate-limit wedge
  is gone on the OVH finalize tier.
- **Commodity gate (bundled libraries):** a bundled third-party library is never the entry and never
  a runtime to provision — a Gradle/Maven `lib/` classpath and a Wine-prefix's internal runtimes are
  subtracted from the "requires" list. Verified live (a Wineskin-wrapped Director work: requires list
  cut from 11 items to 5, dropping the Wine-prefix boilerplate; entry stayed correct).

## Known limits (honest)

- Heavy bundles (1 GB+) run multi-hour on the OVH tier (no step budget yet).
- The commodity gate is phase 1 (structural, for well-known libraries); a prevalence/known-set pass
  for the obscure-library tail is future work.
