"""CODE-SEMANTICS phase — deep-read over EVERY imperative-source member (§P3 ``codesem.py``).

Dispatcher / exec sinks / RFI / fetch-mechanism / runtime-version ceiling / behaviours. NOT gated by
importance rank (a backend front-controller reached only dynamically never ranks, yet its ``switch``
IS the logic a conservator needs). Cheap (tree-sitter over text), so it runs over all source members,
bounded by ``Limits.code_semantics_cap``. Also owns the deep-reader ROUTING predicate + its extension sets.
"""

from __future__ import annotations

from pathlib import Path

from autopsy.domain.model import Finding, IntakeReport
from autopsy.domain.phases._shared import _member_target
from autopsy.domain.phases.findings import _add_findings_priority
from autopsy.domain.ports import DeepReader, Limits
from autopsy.domain.runtime_graph import NodeRole

#: Graph roles that are the artwork's OWN binaries (decompile candidates) vs imported system libs.
_OWN_BINARY_ROLES = (NodeRole.ENTRY, NodeRole.BINARY)

#: Runtime-specific decompilable CONTAINER extensions (Director casts, Java/Flash bundles) — these
#: are the RuntimeDeepReader's real targets even when the graph roles them ASSET/DATA (a ``.dir`` is
#: not a PE so it is not a BINARY node, but ProjectorRays IS its right deep-reader). A node with one
#: of these extensions routes to the ``DeepReader`` (the router dispatches to ProjectorRays/JADX/…).
_DECOMPILE_EXTS = frozenset({".dir", ".dcr", ".dxr", ".cst", ".cxt", ".jar", ".class", ".swf"})
#: Imperative-source members the code-semantics pass reads (dispatcher/sinks/RFI/deadness/behaviour).
#:
#: DELIBERATELY SHORTER than ``codesem.parse.LANG_BY_EXT``, which carries a grammar for 40 suffixes.
#: The difference used to be accidental drift — ``.tcl``/``.awk``/``.ps1``/``.jsx`` had grammar,
#: analyzers, queries, routes and passing tests, and were simply missing here, so none of it ever
#: ran. It is now a stated selection:
#:
#:   * IN  — imperative source a work ships and executes, in any of the languages we can parse.
#:   * OUT — ``.css`` / ``.xml``: parseable, but not imperative; nothing for this pass to say.
#:   * OUT — ``.c``/``.h``/``.cpp``/``.cs``/``.java``/``.go``/``.rs``/``.ls``: these arrive as
#:     DECOMPILED output and travel the causal pass (``_CAUSAL_EXTS``) with their provenance
#:     attached. Admitting them here would also re-route a work that ships its own C sources away
#:     from the deep reader (``_routes_to_deep_reader`` excludes this set) — a separate decision,
#:     not a side effect of fixing a missing suffix.
_SOURCE_EXTS = frozenset(
    {
        # php / bash (dispatcher / sink / RFI analyzers)
        ".php",
        ".php3",
        ".php4",
        ".php5",
        ".phtml",
        ".inc",
        ".sh",
        ".bash",
        ".command",
        # markup host (HTML->JS injection + markup seams) + web scripting + decompiled ActionScript +
        # loose scripting — the generic seam-causal pass reads invocation causality off ALL of these.
        ".html",
        ".htm",
        ".xhtml",
        ".js",
        ".mjs",
        ".cjs",
        ".jsx",
        ".ts",
        ".tsx",
        ".as",
        ".py",
        ".pl",
        ".pm",
        ".rb",
        ".lua",
        ".tcl",
        ".awk",
        ".ps1",
    }
)


def _routes_to_deep_reader(node_id: str, role: NodeRole) -> bool:
    """Whether a node is a deep-READER (decompile) target: an OWN binary OR a runtime container.

    An imperative-source member (``_SOURCE_EXTS`` — .php/.sh/.html/.js/…) is EXCLUDED: the
    code-semantics phase already deep-read it over ALL source members, so routing it here (a source
    ENTRY like ``index.html`` has role ENTRY ∈ _OWN_BINARY_ROLES) would re-run the same codesem pass.
    Such a node falls to the text deep-read (URL/reference extraction) instead — no double codesem."""
    if Path(node_id).suffix.lower() in _SOURCE_EXTS:
        return False
    if role in _OWN_BINARY_ROLES:
        return True
    return Path(node_id).suffix.lower() in _DECOMPILE_EXTS


async def _code_semantics_phase(
    kb: IntakeReport,
    workspace: Path,
    members: list[str],
    *,
    deep_reader: DeepReader | None = None,
    limits: Limits | None = None,
) -> int:
    """Code-semantics deep-read over EVERY imperative-source member (dispatcher / exec sinks /
    RFI / fetch-mechanism / runtime-version ceiling / behaviours).

    NOT gated by the top-N importance rank: a backend front-controller is often reached only
    dynamically (a Flash UI POSTing ``?m=…``) so it never ranks — yet its ``switch`` IS the logic a
    conservator needs. The pass is cheap (tree-sitter over text) so it runs over all source members,
    bounded by ``limits.code_semantics_cap``. Findings feed the graph (dispatcher handler edges via the
    file-reference fold), the analyst leads, and endpoint provenance. Never raises (charter guard).
    Routed through the injected ``deep_reader`` (RoutingDeepReader → SourceCodeDeepReader) so the
    domain core imports no reason-layer code."""
    limits = limits or Limits()
    if deep_reader is None:
        return 0
    src = [m for m in members if Path(m).suffix.lower() in _SOURCE_EXTS]
    if not src:
        return 0
    read = 0
    collected: list[Finding] = []
    for m in sorted(src)[: limits.code_semantics_cap]:
        abspath = _member_target(workspace, m)
        try:
            collected.extend(await deep_reader.deep_read_binary(abspath, kb))
            read += 1
        except Exception as exc:  # one member must not sink the phase
            kb.phase_trace.append(f"code-semantics: failed on {m}: {exc}")
    # Fold PAST the 8000 backstop: static-1 alone can fill it on a big bundle, and these curated
    # control-flow/RFI/deadness facts must not be starved by per-member format findings.
    added = _add_findings_priority(kb, collected)
    kb.phase_trace.append(f"code-semantics: {read} source member(s), {added} new finding(s)")
    return added
