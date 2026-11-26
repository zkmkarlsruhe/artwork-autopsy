"""The atomic unit of knowledge (``Finding``) plus the entry-point, file-tree and provenance
value objects it groups with.

PURE pydantic, dumb data. NO framework imports (charter rule #4). Depends only on the shared
enums (``.enums``), the leaf ``autopsy.textutil`` and stdlib.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from autopsy.domain.model.enums import Authority, Confidence, CopyRole, Layer
from autopsy.textutil import mask_personal_contacts_in

# ---------------------------------------------------------------------------
# The atomic unit of knowledge: a Finding
# ---------------------------------------------------------------------------


class Finding(BaseModel):
    """One evidence-linked fact produced by a tool or a reasoning step.

    The FITS lesson (DESIGN §4): many tools -> one normalized model -> conflicts SURFACED,
    not silently resolved. Every Finding therefore names the tool that produced it and the
    evidence behind it, and carries a confidence + layer so the KB can be organized and audited.

    Tools return ``Finding`` objects directly (charter rule #2); the domain never re-derives them.
    """

    model_config = ConfigDict(frozen=True)

    kind: str = Field(
        description="Finding type, e.g. 'format', 'dependency', 'dead-link', 'fidelity_risk'."
    )
    layer: Layer = Field(description="Which conservation layer this fact belongs to (DESIGN §1B).")
    summary: str = Field(description="Human-readable one-line statement of the fact.")
    detail: dict[str, object] = Field(
        default_factory=dict,
        description="Structured payload — normalized tool output (DESIGN §4).",
    )
    evidence: str = Field(description="What backs the claim (e.g. 'PE imports: qtmlclient.dll').")
    source_tool: str = Field(description="Tool + version that produced it, e.g. 'siegfried 1.11'.")
    confidence: Confidence = Field(default=Confidence.HIGH)
    #: WHO says so — the precedence that decides a conflict (DESIGN §3 / §9.1). Defaults to
    #: DETERMINISTIC because almost every Finding is parsed from bytes by a tool; the conservator
    #: intake (``domain.context``) and the LLM seams set theirs explicitly. This used to live in
    #: ``detail["authority"]``, which NOTHING read — so a conservator's "no IP network" lost to a
    #: strings hit and the report asserted internet traffic for an offline 1994 work.
    authority: Authority = Field(default=Authority.DETERMINISTIC)
    target_path: str | None = Field(
        default=None, description="Member path the finding is about, if file-scoped."
    )
    target_sha256: str | None = Field(
        default=None,
        description="sha256 of the target member's bytes (the run-graph node digest), stamped at "
        "fold time; None when the target maps to no graphed member. Not part of ``finding_key``.",
    )

    @model_validator(mode="before")
    @classmethod
    def _authority_from_legacy_detail(cls, data: object) -> object:
        """Recover ``authority`` from the pre-field ``detail["authority"]`` when re-reading an old
        manifest. Every manifest written before the field existed carries the conservator's
        authority only in that dict key; ``corpus_narrate.py`` re-narrates exactly those, so
        without this the evaluation harness cannot measure the thing the field was added for."""
        if isinstance(data, dict) and "authority" not in data:
            legacy = (data.get("detail") or {}).get("authority")
            if legacy:
                return {**data, "authority": legacy}
        return data

    @model_validator(mode="before")
    @classmethod
    def _mask_personal_contacts(cls, data: object) -> object:
        """Personal e-mail addresses / phone numbers lifted from work content (a speaker's text on a
        conference disc, a readme) are masked HERE, where every fact enters the record — so the KB,
        the reports and every prompt built from findings carry ``j…@example.org``, never the
        address. ``target_path`` is a member path and stays the real one."""
        if not isinstance(data, dict):
            return data
        out = dict(data)
        for key in ("summary", "evidence", "detail"):
            if key in out:
                out[key] = mask_personal_contacts_in(out[key])
        return out


class DecompileResult(BaseModel):
    """The typed handback for ONE persisted decompiled-source tree (runtime-architecture-review P4/H6).

    A deep reader that recovers source (ProjectorRays for Director, JADX for Java, ffdec for Flash, …)
    persists it under ``analysis/<runtime>/<artifact>/`` and, historically, announced it only via a
    ``kind='decompile'`` Finding carrying a loose ``detail['outdir']`` string. The causal + net-probe
    passes re-discovered those by scanning ``kind in _DECOMPILE_KINDS`` and reading the dict key — so a
    reader that mis-stamped the detail was SILENTLY invisible to the causal pass. This object makes the
    decompile→causal contract explicit and validated: the pipeline parses each decompile Finding into
    one of these (``domain.pipeline.decompile_results``), logging a coverage-gap for any that can't be —
    never a silent drop. Frozen: a resolved handback is a fact about what was produced."""

    model_config = ConfigDict(frozen=True)

    from_member: str = Field(
        description="The bundle member the source was recovered FROM (its owner)."
    )
    outdir: str = Field(description="Absolute path of the persisted decompiled-source tree.")
    runtime: str = Field(
        default="", description="Runtime segment of the outdir (director/java/flash/…), '' if none."
    )
    tool: str = Field(default="", description="Decompiler that produced it (ProjectorRays/JADX/…).")
    report_path: str | None = Field(
        default=None,
        description="Optional decompiler report/manifest path, if the reader wrote one.",
    )


class ContentCopies(BaseModel):
    """Byte-identical decompile targets that were deep-read ONCE (``domain.phases.deepread``).

    The typed alias channel from deep-read to the causal pass: ``read_as`` is the member actually
    decompiled, ``copies`` every member sharing its bytes (``read_as`` first), ``outdirs`` the
    decompiled trees that read produced. The causal pass re-anchors those trees' results onto each copy
    that lives in a different directory, where its relative references resolve differently."""

    model_config = ConfigDict(frozen=True)

    read_as: str = Field(description="Member id of the copy that was deep-read.")
    copies: list[str] = Field(description="Member ids sharing its bytes, read_as first.")
    sha256: str = Field(description="The shared content hash.")
    outdirs: list[str] = Field(
        default_factory=list, description="Decompiled-source trees the one read produced."
    )


#: Last-resort backstop on ``IntakeReport.findings`` growth: a vendored-dependency decompile tree
#: (the real 21,674-finding bundled-java case) must not bloat the KB unbounded. Enforced by EVERY
#: fold path — the pipeline's ``_add_findings`` AND the analyst's ``_merge_findings`` — so the cap
#: can't be bypassed through the agent-session extraction tools. Single source of truth (config
#: ``budgets.max_findings`` mirrors this default).
DEFAULT_MAX_FINDINGS = 8000


def finding_key(f: Finding) -> tuple[str, str, str, str]:
    """The content-dedup key for a Finding so a node accretes a fact ONCE (never re-emitted per
    round). SHARED by every fold path so the two dedup call sites can't silently drift."""
    return (f.kind, f.layer.value, f.summary, f.target_path or "")


# ---------------------------------------------------------------------------
# Entry point — authority is INVERTED: deterministic owns it (DESIGN §3, Part B #2)
# ---------------------------------------------------------------------------


class EntryPoint(BaseModel):
    """The launch file that determines runtime + base-VM (DESIGN §3).

    Authority is the crux: a deterministic header/manifest parse (PE AddressOfEntryPoint, ELF
    e_entry, JAR Main-Class, autorun.inf ``open=``, package.json ``main``, .desktop ``Exec=``)
    OWNS the entry point. The LLM is a fallback + intent-disambiguator only; a contradicting
    header is a HARD override of any LLM guess.
    """

    path: str = Field(description="Path of the launch file inside the bundle, e.g. 'PLAY.exe'.")
    kind: str = Field(description="Launcher kind, e.g. 'director-projector', 'jar', 'html'.")
    authority: Authority = Field(
        description="deterministic (header/manifest) wins; llm-fallback only when none found."
    )
    evidence: str = Field(description="e.g. 'PE subsystem GUI; autorun.inf open=PLAY.exe'.")
    confidence: Confidence = Field(default=Confidence.HIGH)

    @field_validator("path")
    @classmethod
    def _member_path(cls, v: str) -> str:
        """A member path, never the analyst's jail address of it: the ``unpacked:`` root label
        names the same member root the deterministic paths are relative to."""
        return v.removeprefix("unpacked:").lstrip("/") if v.startswith("unpacked:") else v


# ---------------------------------------------------------------------------
# File tree / structure
# ---------------------------------------------------------------------------


class FileNode(BaseModel):
    """One member of the unpacked tree (DESIGN §4 ``unpack``)."""

    path: str
    size: int = 0
    is_dir: bool = False
    exec_bit: bool = False
    has_resource_fork: bool = Field(
        default=False,
        description="AppleDouble/HFS resource fork present — DO NOT flatten (DESIGN §9.1).",
    )
    is_nested_archive: bool = False
    sha256: str | None = None


class FormatCount(BaseModel):
    """Per-format roll-up for the file-tree KB doc (DESIGN §6.1 ``structure.formats``)."""

    puid: str | None = None
    format: str
    mime: str | None = None
    count: int = 1
    validity: str = "n/a"
    evidence: str = ""
    source_tool: str = ""


class Structure(BaseModel):
    """The unpacked tree + format roll-up (DESIGN §6.1 ``structure``)."""

    tree_summary: str = ""
    nodes: list[FileNode] = Field(default_factory=list)
    formats: list[FormatCount] = Field(default_factory=list)
    unknown: list[str] = Field(
        default_factory=list, description="Members with no PUID / 'data' magic."
    )
    fork_carriers: list[str] = Field(
        default_factory=list, description="Resource-fork-bearing members (Mac OS 9 etc.)."
    )


# ---------------------------------------------------------------------------
# Notes / risks / guesses (DESIGN §6.1 ``notes`` / ``guesses``)
# ---------------------------------------------------------------------------


class Note(BaseModel):
    """A tagged KB note (DESIGN §6.1 ``notes``), e.g. no-emulator / dead-link."""

    kind: str
    layer: Layer
    note: str
    evidence: str = ""


class Guess(BaseModel):
    """An LLM claim explicitly flagged as a guess (DESIGN §6.1 ``guesses`` field rule)."""

    claim: str
    confidence: Confidence = Confidence.LOW
    basis: str = ""
    verify_in_rvmc: bool = True


# ---------------------------------------------------------------------------
# Provenance (DESIGN §6.1 footer)
# ---------------------------------------------------------------------------


class SourceInfo(BaseModel):
    """Where the bundle came from (DESIGN §6.1 ``source``)."""

    key: str = Field(description="'s3://.../artwork.zip' or 'local'.")
    filename: str
    sha256: str | None = None
    members: int = 0
    copy_role: CopyRole = CopyRole.ACCESS_COPY
