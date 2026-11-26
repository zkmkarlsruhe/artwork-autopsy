"""Typed application settings (charter "Config"): env-first, overlaid by an optional config.toml.

ONE ``Settings`` object, validated at startup and INJECTED (never read ad-hoc deep in the code).
Env wins; an optional ``config.toml`` provides defaults. Secrets only via env/file — never
committed (ship ``.env.example`` + ``config.toml.example``).

Nested settings use the ``AUTOPSY_`` prefix + ``__`` delimiter, e.g.::

    AUTOPSY_LLM__BASE_URL=http://litellm:4000/v1
    AUTOPSY_STORAGE__BACKEND=drive
    AUTOPSY_WEB_UI__ENABLED=false
"""

from __future__ import annotations

import logging
import tomllib
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
)

_log = logging.getLogger(__name__)


class LLMSettings(BaseModel):
    """The LiteLLM (OpenAI-compatible) seam. Engine uses ALIASES only — never model ids (charter)."""

    base_url: str = "http://localhost:4000/v1"
    api_key: str = "sk-nokey"
    # Capability -> LiteLLM alias mapping. The domain asks for a capability; the adapter maps it.
    alias_fast: str = "analysis/fast"
    alias_think: str = "analysis/think"
    alias_vision: str = "analysis/vision"
    alias_code: str = "analysis/code"
    #: The analyst-session tier (INVESTIGATE) — its OWN alias so the tool-loop model is chosen
    #: independently of the cheap high-volume classify (FAST). Wants a tool-calling-native/agentic
    #: model (devstral/qwen-coder), not a reasoning model.
    alias_agent: str = "analysis/agent"
    #: The FINALIZE tier — the end-goal verdict synthesis (one focused shot over the gathered evidence,
    #: NO tools). Its OWN alias so a big/thinking model can be dialed in here independently of the
    #: tool-loop AGENT model (the layered-model design: explore on a tool-reliable model, synthesize on
    #: a reasoning model). Set AUTOPSY_LLM__ALIAS_FINALIZE to swap it per deployment / smoke test.
    alias_finalize: str = "analysis/finalize"
    #: SYNTHESIS PANEL — comma-separated aliases, one per contradiction-hunting pass. Empty falls
    #: back to ``alias_finalize`` repeated. Measured on one unchanged fact table: four passes of
    #: gpt found 6 distinct contradictions (only 2 in every run), four passes of opus found 3 — the
    #: same 3 every time. Neither found the other's. Model FAMILY, not pass count, is what widens
    #: coverage here, so the panel is a list of aliases rather than a number.
    alias_synthesis_panel: str = ""
    #: Per-tier FALLBACK aliases (comma-separated, tried in order) for when the tier's alias keeps
    #: failing TRANSIENTLY — a gateway 5xx/429 past the SDK's own retries, or a 400 whose body is a
    #: provider-side "internal server error"/overloaded/timeout (measured: one alias answered that
    #: 9x in 5 h and each one killed a session). Permanent rejections (schema, tool, auth, context
    #: length) never fall back. Empty = no fallback (transient 400s are still retried in place).
    alias_fast_fallbacks: str = ""
    alias_think_fallbacks: str = ""
    alias_vision_fallbacks: str = ""
    alias_code_fallbacks: str = ""
    alias_agent_fallbacks: str = ""
    alias_finalize_fallbacks: str = ""
    #: The OpenAI client retries transient failures (HTTP 429 rate-limit / 5xx) with exponential
    #: backoff, honoring ``Retry-After``. The gateway's per-minute TOKEN cap (TPM) resets each minute,
    #: so enough retries RIDE OUT a throttle instead of the investigate session dying on the 429. The
    #: SDK default (2) is too few under a saturated shared key — a long agentic run makes many requests
    #: and a single unretried 429 kills the whole session mid-investigation.
    max_retries: int = 8
    #: Characterisations the EVAL phase grades at once (each grade + its re-read loop stays
    #: sequential in one worker). A grade is a thinking-tier call of ~100-130 s, so a sequential
    #: eval of 19 contracts took ~55 min. Capped at the judge's process-wide sync brake (4 in flight,
    #: halved on a 429) when the eval starts. 1 = sequential.
    eval_workers: int = 4
    request_timeout_s: float = (
        120.0  # per-attempt HTTP timeout (generous — long agentic generations)
    )
    #: Input budget (tokens) for a single-shot prompt built from a whole record (the understand
    #: narration). Must fit the SMALLEST context window among the tier's alias and its fallbacks,
    #: output included: an oversized prompt is rejected by the model (ContextWindowExceeded) and the
    #: gateway's context fallback then routes it to a paid provider. Engine uses aliases only, so the
    #: window is configuration, not a lookup.
    prompt_budget_tokens: int = 100_000


class StorageSettings(BaseModel):
    """Pluggable storage (DESIGN §2.1): local disk default, or a vmctl artwork drive; S3 not implemented yet."""

    backend: Literal["local", "s3", "drive"] = "local"
    # local: <root>/jobs/<id>/ · drive: <root> is a drives root holding one
    # per-artwork drive per job (<root>/<artwork_id>/{artwork,unpacked,analysis})
    root: str = "state"
    # Hard ceiling on a single multipart upload (POST /jobs). The upload is STREAMED to disk in
    # bounded chunks and aborted the moment it crosses this — a hostile/huge bundle must not be
    # read whole into RAM (OOM the API). 0 disables the cap. Default 16 GiB (an artwork bundle is
    # large, but not unbounded).
    max_upload_bytes: int = 16 * 1024**3
    # s3 / minio: reserved for a future backend; backend == 's3' raises NotImplementedError today
    endpoint: str | None = None
    bucket: str | None = None
    access_key: str | None = None
    secret_key: str | None = None
    region: str | None = None


class JobStoreSettings(BaseModel):
    """The Postgres job store + runner knobs (job-orchestration-design.md §3-4).

    Liveness is HEARTBEAT-based, never wall-clock-idleness-based: a healthy multi-hour job is
    never stolen; a dead runner's job requeues once its heartbeat goes stale.
    """

    database_url: str = "postgresql://autopsy:autopsy@localhost:5432/autopsy"
    heartbeat_s: int = 10  # runner stamps the claim this often while the child lives
    stale_after_s: int = 90  # heartbeat older than this => the runner is dead => requeue
    # Staging has NO heartbeat (one blocking copy) and a multi-GB cross-FS copy is legitimate —
    # its dead-row horizon must dwarf any real copy, never the 90s heartbeat horizon (CX7 P1).
    staging_stale_after_s: int = 1800
    poll_interval_s: float = 1.0  # claim-loop sleep when the queue is empty
    max_attempts: int = 3  # stale/crashed requeues before the job fails for good
    #: On timeout, how long the runner waits for the child to compose a graceful done-partial
    #: (cooperative-cancel flag) before hard-killing it. Big enough to cover the understand-narration
    #: + artifact write; small in tests so timeout enforcement stays fast.
    graceful_stop_s: int = 120


class WebUISettings(BaseModel):
    """Mountable + disable-able web UI (charter / DESIGN §2.1). Disabled -> 404 in fleet mode."""

    enabled: bool = True


class SidecarSettings(BaseModel):
    """URLs of the JVM/Ghidra side-car services (charter Container): NOT baked into the worker."""

    jhove_url: str | None = None  # JHOVE service
    tika_url: str | None = "http://localhost:9998"  # Apache Tika /rmeta
    pyghidra_mcp_url: str | None = None  # pyghidra-mcp (Ghidra + JVM)
    radare2_mcp_url: str | None = None
    #: wayback-mcp — the shared Internet Archive side-car (CDX / availability / raw-fetch). The
    #: wayback SPECIALIST sub-agent drives it to resolve a dead artwork endpoint's original response.
    #: Unset → the specialist reports 'no archive backend' and the analyst falls back to inference.
    wayback_mcp_url: str | None = None  # e.g. "http://wayback-mcp:8000"
    #: The Java deep-read side-car (jdeps + CFR/Vineflower/Procyon/jadx/Krakatau) behind the OpenAPI
    #: HTTP server. When unset the reader still emits the pure-Python MANIFEST/era facts and degrades
    #: the decompiler half to a flagged note (charter guard). (Replaces ``java_deep_read_container``.)
    java_deep_read_url: str | None = None  # e.g. "http://java-deep-read:8000"
    #: The Director deep-read side-car — ProjectorRays behind the OpenAPI HTTP server
    #: (``docker/sidecar_server.py``). POST the artifact, get the Lingo tree back as a tar; no
    #: ``docker exec``, no shared mount. Unset → the reader degrades the Lingo decompile to a flagged
    #: note (charter guard). (Replaces the old ``director_deep_read_container``.)
    director_deep_read_url: str | None = None  # e.g. "http://director-deep-read:8000"
    #: The Flash deep-read side-car (JPEXS FFDec) behind the OpenAPI HTTP server. When unset the
    #: reader still emits the pure-Python SWF header/AVM/URL facts and degrades the ActionScript
    #: decompile to a flagged note (charter guard). (Replaces ``flash_deep_read_container``.)
    flash_deep_read_url: str | None = None  # e.g. "http://flash-deep-read:8000"
    #: The .NET deep-read side-car (ilspycmd, IL → C#) behind the OpenAPI HTTP server. When unset the
    #: reader still emits the pure-Python CLR-version + AssemblyRef facts and degrades the ilspycmd
    #: decompile to a flagged note (charter guard). (Replaces ``dotnet_deep_read_container``.)
    dotnet_deep_read_url: str | None = None  # e.g. "http://dotnet-deep-read:8000"
    #: The Unity deep-read side-car (AssetRipper / il2cpp dumper) behind the OpenAPI HTTP server —
    #: the client tars the bundle root, the server expands + exports. When unset the reader still
    #: emits the pure-Python data-layout facts (Unity version, Mono-vs-IL2CPP backend, platform) and
    #: degrades the export to a flagged note (charter guard). (Replaces ``unity_deep_read_container``.)
    unity_deep_read_url: str | None = None  # e.g. "http://unity-deep-read:8000"


class BudgetSettings(BaseModel):
    """Loop guardrail defaults (DESIGN §3.3)."""

    max_rounds: int = 3
    #: The CIRCLE-CHECK interval (seconds). The analyst runs until the work is SOLVED (complete) or
    #: CONVERGED (a session adds no new knowledge) — there is NO time/cost cap (the goal is to figure
    #: the work out; academic GWDG compute is free). Every ``ask_interval_s`` of runtime we ASK the
    #: researcher whether to keep going (loops happen) — never a silent kill. Headless: no ask, so
    #: convergence alone terminates. 0 / None = never ask (rely on convergence).
    ask_interval_s: int = 1200
    #: Runaway ceiling (seconds) for the runner's HARD kill. 0 = NEVER auto-kill — a job runs (or
    #: stalls on a researcher circle-check) until it finishes or the researcher cancels; stalling is
    #: idle and costs nothing, and a kill loses work. A positive value is a last-resort backstop only.
    max_job_runtime_s: int = 0
    #: Worker threads for the deterministic static-1 member scan (siegfried/magika/Tika/parse per
    #: file — the dominant cost on big bundles: ~18 min for 1780 members, sequential). The scan is
    #: embarrassingly parallel across members; this pools it. 0 = auto (min(32, cpu*2)); IO-bound
    #: tools (subprocess/HTTP side-cars) benefit from > cpu threads. Give the VM more cores → faster.
    max_static_workers: int = 0
    #: Cap on members the static-1 all-files pass covers (cost discipline, DESIGN §3.3 / §10).
    #: A pathological huge tree is SAMPLED to this many members and the skip is LOGGED (never
    #: silent truncation). 0 / negative = uncapped.
    max_static1_members: int = 2000
    #: Backstop cap on member nodes the run graph seeds. Vendored-runtime subtrees are collapsed to
    #: one opaque node BEFORE this (autopsy.domain.scoping); this bounds what a missed/ambiguous
    #: large tree (e.g. an un-confirmed web-archive) can still explode to. 0 / negative = uncapped.
    #: Counted AFTER AppleDouble sidecars fold into their data fork. Measured: two classic-Mac CD-ROMs
    #: need 1,189 and 2,044 nodes after folding (2,363 / 3,767 members) — 1,200 left 828 of the second
    #: disc's 2,028 files ungraphed. Viewer (drill-down), report SVG (160-node cut) and prompts (bounded
    #: excerpts) do not scale with this; build time and manifest size grow linearly.
    max_graph_nodes: int = 4000
    #: Cap on mined NETWORK endpoint nodes in the run graph. The graph is a HUMAN navigation aid, not
    #: an endpoint dump — 200 nodes is unreadable. Keep the most-referenced few; extraction still keeps
    #: every endpoint in the network LAYER/findings. Separate from ``max_graph_nodes`` (that bounds
    #: MEMBER nodes; network nodes are mined AFTER the member-budget filter). 0 / negative = uncapped.
    max_network_nodes: int = 15
    #: Above this many DISTINCT network endpoints, the automated system STOPS trying to evaluate them —
    #: deciding which of hundreds of mined URLs are artwork-essential is the RESEARCHER's call, not an
    #: automated one. The run asks for scoping guidance (blocking ``ask`` in the web UI); headless it
    #: records them all in the network layer, flags "researcher scoping required", and does NOT
    #: auto-resolve (no wall-clock burned). Extraction stays complete either way.
    max_auto_network_endpoints: int = 10
    #: ONE cumulative unpack allowance for the whole JOB (uncompressed bytes across every extraction).
    #: The unpack tool's bomb guard is PER ARCHIVE and re-arms on every call, so a bundle holding many
    #: nested archives could expand to breadth x rounds times that cap with nothing bounding the job.
    #: Every extraction now draws this allowance down; when it runs out the recursion stops and the
    #: KB carries a flagged note (degraded, never silently complete). Default = the per-archive cap,
    #: so a normal single-bundle job behaves exactly as before.
    max_unpack_bytes: int = 32 * 1024**3
    #: Same, for extracted ENTRY count (the inode-bomb dimension) across the whole job.
    max_unpack_entries: int = 500_000
    #: Backstop cap on total findings folded into one KB. A huge decompiled DEPENDENCY tree can emit
    #: tens of thousands (bundled-java-app: 21,674 from 109 members — mostly vendored-jar decompilation);
    #: beyond this, new findings are dropped and the count LOGGED. Vendored subtrees are scoped out
    #: BEFORE this (scoping + entry-point); this is the last-resort backstop. 0 / negative = uncapped.
    max_findings: int = 8000


class InvestigateSettings(BaseModel):
    """The analyst-session loop (agentic-investigation-design.md).

    Deliberately NO token/cost budgets — the analyst runs until the work is SOLVED or CONVERGED. The
    only bounds are a per-session STEP CAP (flaky-model insurance) and a high session CEILING (same);
    the researcher circle-check rides on ``budgets.ask_interval_s``.
    """

    #: NO STEP CAP by default (``None`` → unlimited requests). A work with 300 URLs needs to review
    #: 300 sites, and ANY fixed cap would starve it (a missed endpoint = an unrestorable work). The
    #: agent works until the picture is coherent; note-as-you-go keeps a stop graceful. Set a positive
    #: int ONLY as a runaway backstop for a pathological infinite loop.
    max_steps: int | None = None
    #: Session CEILING — the sole runaway backstop on the loop (a flaky model that never converges).
    #: Normal runs stop FAR below this on convergence (a session adds no new knowledge) or the
    #: analyst's own ``complete``; the ceiling only catches a pathological churn. NOT a cost bound.
    max_sessions: int = 100
    #: Which system-prompt template drives the analyst (``reason/prompts/<name>.md``). Default is
    #: ``investigate-verify`` — the clean serial prompt matrix (a Director-projector run) showed it wins on
    #: every axis vs the baseline: it CONVERGES (complete), classifies LITERAL/FIELD-DEFAULT/
    #: CONSTRUCTED correctly by reading the code (its one hard rule: no endpoint origin without a
    #: read_slice citation), AND is more efficient (9 reads vs 29 — it doesn't loop). A/B other
    #: variants here without a code change.
    prompt: str = "investigate-verify"


class IdentityResearchSettings(BaseModel):
    """External identity research (``research_identity``): the analyst sends identity clue strings
    — names, titles, an ISBN, a domain — to open catalogues (Internet Archive, Wikidata, Open
    Library). ``enabled = false`` (``AUTOPSY_IDENTITY_RESEARCH__ENABLED=false``) removes the tool
    for every job; a job can also opt out alone (``offline_identity``). The deterministic
    identity-clues extraction runs either way."""

    enabled: bool = True


class _TomlSource(PydanticBaseSettingsSource):
    """Settings source that overlays values from an optional ``config.toml``."""

    def __init__(self, settings_cls: type[BaseSettings], path: Path) -> None:
        super().__init__(settings_cls)
        self._path = path

    def get_field_value(self, field: Any, field_name: str) -> tuple[Any, str, bool]:
        return None, field_name, False

    def __call__(self) -> dict[str, Any]:
        if not self._path.is_file():
            return {}
        with self._path.open("rb") as fh:
            return tomllib.load(fh)


class Settings(BaseSettings):
    """The single, injected application configuration object."""

    model_config = SettingsConfigDict(
        env_prefix="AUTOPSY_",
        env_nested_delimiter="__",
        extra="ignore",
    )

    llm: LLMSettings = Field(default_factory=LLMSettings)
    storage: StorageSettings = Field(default_factory=StorageSettings)
    jobstore: JobStoreSettings = Field(default_factory=JobStoreSettings)
    web_ui: WebUISettings = Field(default_factory=WebUISettings)
    sidecars: SidecarSettings = Field(default_factory=SidecarSettings)
    budgets: BudgetSettings = Field(default_factory=BudgetSettings)
    investigate: InvestigateSettings = Field(default_factory=InvestigateSettings)
    identity_research: IdentityResearchSettings = Field(default_factory=IdentityResearchSettings)

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        """Precedence: init > env > .env > config.toml > file secrets (env wins over the TOML)."""
        toml_path = Path(__import__("os").getenv("AUTOPSY_CONFIG_TOML", "config.toml"))
        return (
            init_settings,
            env_settings,
            dotenv_settings,
            _TomlSource(settings_cls, toml_path),
            file_secret_settings,
        )


def get_settings() -> Settings:
    """Build the validated ``Settings`` (call once at startup, then inject)."""
    settings = Settings()
    sc = settings.sidecars
    configured = sorted(
        name
        for name, val in (
            ("java", sc.java_deep_read_url),
            ("director", sc.director_deep_read_url),
            ("flash", sc.flash_deep_read_url),
            ("dotnet", sc.dotnet_deep_read_url),
            ("unity", sc.unity_deep_read_url),
            ("ghidra", sc.pyghidra_mcp_url),
        )
        if val
    )
    # NEVER log the key value — only whether a real (non-sentinel) key is present.
    _log.info(
        "settings loaded: gateway=%s, api_key_present=%s, side-cars=%s",
        settings.llm.base_url,
        bool(settings.llm.api_key) and settings.llm.api_key != "sk-nokey",
        configured or "none",
    )
    return settings
