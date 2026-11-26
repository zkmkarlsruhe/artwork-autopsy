"""Vendored / authored / commodity classification of individual bundle members.

The companion to :mod:`autopsy.domain.scoping.opaque`: where that module scopes whole SUBTREES, this
one classifies a single member as a third-party library artifact vs the artist's authored hand — the
unified COMMODITY-vs-AUTHORED signal (deterministic EXTRACT; the agent JUDGES).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

from autopsy.domain.scoping.opaque import is_generated_file

#: Directories that hold a project's THIRD-PARTY dependency jars/dlls (Maven/Gradle/ant conventions).
_VENDOR_LIB_DIRS: frozenset[str] = frozenset(
    {"lib", "libs", "dependency", "dependencies", "deps", "jars", "modules", "ext", "vendor"}
)
_VENDOR_ARTIFACT_EXTS: tuple[str, ...] = (".jar", ".dll", ".so", ".dylib")
#: A Maven/semver version token in an artifact name: ``byte-buddy-1.15.11.jar``, ``selenium-4.28.0``.
#: Two-plus dotted numerics after a ``-`` — strong "published third-party artifact" signal (the
#: artist's own jar is ``BundledJavaApp.jar``, not ``foo-1.2.3.jar``).
_VENDOR_VERSION_RE = re.compile(r"-\d+(?:\.\d+)+")

#: MANIFEST attrs that self-identify a jar as a third-party library: an OSGi bundle id / a JPMS module
#: name / a named vendor — the "vendor manifest" content signal (generic: any vendor, no hardcoded
#: library names). Single source of truth for the commodity classifier AND the entry picker.
VENDOR_MANIFEST_KEYS = (
    "Implementation-Vendor",
    "Bundle-SymbolicName",
    "Bundle-Vendor",
    "Automatic-Module-Name",
)
#: A ``Created-By`` that names a BUILD TOOL (Maven/Gradle/Ant/…) — a published-by-a-toolchain signal.
#: A bare JDK/compiler ``Created-By`` (``1.4.2_09 (Apple Computer)``) is NOT a build tool, so an old
#: hand-built lib like antlr stays a BARE jar and falls to the name rule (matches marc's antlr case).
BUILD_TOOL_CREATED_BY = re.compile(
    r"maven|gradle|apache ant|\bsbt\b|\bbnd\b|kotlin|leiningen|buildr", re.IGNORECASE
)


def is_vendor_manifest(manifest: Mapping[str, object]) -> bool:
    """Whether a jar's MANIFEST attrs self-identify it as a third-party library: a vendor/bundle/module
    attr, or a build-tool ``Created-By``. The CONTENT library signal (shared by the commodity classifier
    and the entry-point picker — a library is never the work's entry, wherever it sits)."""
    if any(manifest.get(k) for k in VENDOR_MANIFEST_KEYS):
        return True
    created_by = str(manifest.get("Created-By") or "")
    return bool(BUILD_TOOL_CREATED_BY.search(created_by))


def is_vendored_artifact(rel: str) -> bool:
    """Whether ``rel`` is a loose THIRD-PARTY library artifact — a version-named jar/dll/so sitting
    in a dependency dir (``lib/byte-buddy-1.15.11.jar``), which the opaque-subtree detector does NOT
    collapse (loose libs are not a fingerprinted runtime subtree). Never the artwork's entry point,
    and its decompilation is dependency code, not the artist's hand.

    Deliberately conservative to keep the false-positive rate near zero: requires BOTH a lib-ish
    parent dir AND a Maven/semver version suffix, so a work's own ``mywork-1.0.jar`` at the bundle
    root (no lib dir) is untouched. This is the bundled-java-app fix — entry resolved to a byte-buddy
    lib jar because loose lib jars were never scoped out.
    """
    low = rel.lower()
    if not low.endswith(_VENDOR_ARTIFACT_EXTS):
        return False
    segs = low.split("/")
    if not any(s in _VENDOR_LIB_DIRS for s in segs[:-1]):
        return False
    return bool(_VENDOR_VERSION_RE.search(segs[-1]))


def is_library_artifact_name(name: str) -> bool:
    """Whether ``name`` is a bare THIRD-PARTY LIBRARY artifact FILENAME — regardless of location.

    The name-level companion to :func:`is_vendored_artifact`: that one needs a ``lib/`` dir in the
    PATH (grounded on where the file sits), but the run-graph projects bundled dependency jars into
    ``layers.guest.runtime`` as bare LABELS (``antlr-2.7.7.jar``) with no path to test. A runtime
    ENGINE is a name like ``Java`` / ``QuickTime`` / ``Director`` — NEVER a versioned ``*.jar`` /
    ``*.dll`` filename. So a runtime label that IS a versioned library-artifact filename is a bundled
    dependency mislabelled as an engine; drop it from the requires list (it ships with the work,
    it is not a runtime to provision). Conservative: requires BOTH the artifact ext AND a semver
    token, so a plain engine label or a work's own ``mywork.jar`` is untouched."""
    low = name.strip().lower().rsplit("/", 1)[-1]
    if not low.endswith(_VENDOR_ARTIFACT_EXTS):
        return False
    return bool(_VENDOR_VERSION_RE.search(low))


# ── the unified COMMODITY-vs-AUTHORED signal (deterministic EXTRACT; the agent JUDGES) ──────────

#: Whole-file SHA-256 known-set of catalogued COMMODITY builds (a bundled third-party runtime/library
#: build that recurs across works). This is the AUTHORITATIVE content-PREVALENCE signal — the autopsy
#: doctrine's canonical way to tell authored from commodity: EXACT-CONTENT prevalence (a build the
#: goldens / cross-corpus already know), NEVER a hardcoded artifact name and NEVER a kind rule ("all
#: network endpoints are commodity"). Seeded from goldens + grown from ``fingerprint-miss`` promotions
#: (see docs/design/classifier-fingerprint-design.md §3.1); EMPTY until a catalog is provisioned, at
#: which point a member whose exact bytes match is commodity regardless of how it is named or where it
#: sits. The structural signals below are the no-catalog FALLBACK — the same "the auto heuristic is
#: only the pre-catalog default" split ``detect_opaque_subtrees`` already uses for ``auto``.
COMMODITY_HASHES: frozenset[str] = frozenset()

#: Cross-corpus PREVALENCE threshold: a member whose exact bytes (or normalised name + version) occur
#: in at least this many OTHER works of the museum's corpus is commodity. One other work can be the
#: same artist's second piece; two independent ones make it redistributed. A file unique to its work
#: is never commodity by this signal (the artist's own code stays authored).
PREVALENCE_MIN_WORKS = 2


@dataclass(frozen=True)
class CommoditySignal:
    """A deterministic, GENERIC verdict that a member is COMMODITY — a bundled third-party runtime /
    library / machine-generated artifact — not the artist's authored hand.

    ``signal`` names WHICH generic mechanism fired (a content-prevalence hash, a vendored subtree, a
    version-named library artifact, a machine-generated file) — never a hardcoded artifact name.
    ``reason`` is a human gloss. ``confidence`` gates whether the pipeline may auto-subtract it:

      * ``confident`` — clearly not the artist's authorship: a prevalence-hash hit, an auto-opaque /
        vendored subtree member, a machine-generated file. Safe to auto-subtract.
      * ``ambiguous`` — a BARE version-named jar (no self-declared Maven coordinate, no third-party
        vendor manifest) whose NAME matches the work's own bundle name: with no content to decide it, it
        could be the artist's OWN launchable jar (a gradle app jar is filename-identical to a dependency
        jar). marc's rule: this genuinely-undecidable "artist's own vs third-party lib" call is a
        conservator's, not a heuristic's — the commodity-scope gate surfaces these to the researcher
        (HITL), exactly like the network-scope gate defers endpoint scoping. A jar that SELF-DECLARES a
        (non-work) coordinate or vendor manifest, or a bare lib whose name differs from the work, is
        confident commodity.

    Either way this is an EXTRACTED signal the researcher/agent may override, not a final verdict
    (autopsy: deterministic tools extract generic signals, the human/agent judges)."""

    signal: str  # "prevalence-hash" | "vendored-runtime" | "library-artifact" | "generated"
    reason: str
    confidence: str = "confident"  # "confident" | "ambiguous"


def sole_bundle_root(members: list[str]) -> str:
    """The single top-level directory every FILE member sits under (the bundle wrapper dir), or ``""``
    when the file members span several tops. Used to spot an authored anchor (a jar named like the work).

    Only real bundle FILE PATHS count — a member id must be a relative path (has a ``/``) that is not a
    URL. Semantic / reference nodes are NOT part of the bundle's directory structure and would otherwise
    fracture the top set: a system-library import (``KERNEL32.dll``, ``libc.so.6``), the archive node
    (``bundle.zip``), an external tool ref, or a ``network-endpoint`` (``https://…``). Without this a
    jpackage ``<Name>/{bin,lib}`` bundle — whose files DO share one wrapper dir — wrongly reads as
    multi-top and the artist's own ``<Name>.jar`` loses its authored-anchor protection."""
    tops = {m.split("/", 1)[0] for m in members if m and "/" in m and "://" not in m}
    return next(iter(tops)) if len(tops) == 1 else ""


#: A leading Maven/semver coordinate boundary — ``foo-1.2.3`` -> coordinate ``foo`` (mirrors the
#: ``-<digits>`` version-token convention :data:`_VENDOR_VERSION_RE` keys on).
_COORD_SPLIT = re.compile(r"-\d")


def _coordinate_name(name: str) -> str:
    """The library COORDINATE of a filename/dir — its name with the version + extension stripped
    (``Strata-1.250129.0.jar`` -> ``strata``). Lower-cased for comparison."""
    stem = name.rsplit("/", 1)[-1]
    if "." in stem:
        stem = stem.rsplit(".", 1)[0]
    return _COORD_SPLIT.split(stem, 1)[0].strip().lower()


def is_authored_anchor(member: str, bundle_root: str) -> bool:
    """Whether a version-named artifact is a plausible AUTHORED anchor — its coordinate name matches
    the work's own bundle name (a gradle app jar ``Strata-1.2.jar`` shipped inside a
    ``Strata-1.2/`` bundle). Such a jar is STRUCTURALLY a library yet is very likely the
    artist's own launchable jar, so the commodity-scope gate must surface it to the researcher rather
    than silently subtract it. Generic (a name/coordinate match, not a hardcoded work name)."""
    if not bundle_root:
        return False
    a = _coordinate_name(member)
    b = _coordinate_name(bundle_root)
    return bool(a and b and (a == b or a.startswith(b) or b.startswith(a)))


def coordinate_matches_work(maven_coordinate: str | None, bundle_root: str) -> bool:
    """Whether a jar's self-declared Maven ``groupId/artifactId`` names the WORK itself (its artifactId
    matches the work's own bundle name) — i.e. the artist published their OWN jar with a coordinate.
    Such a jar is AUTHORED (exempt), not a third-party library. Reuses the same generic coordinate/name
    comparison as :func:`is_authored_anchor` on the artifactId half of the coordinate."""
    if not maven_coordinate:
        return False
    artifact = maven_coordinate.rsplit("/", 1)[-1]
    return is_authored_anchor(artifact, bundle_root)


def commodity_signal(
    member: str,
    *,
    under_opaque: str | None = None,
    sha256: str | None = None,
    known_hashes: frozenset[str] = COMMODITY_HASHES,
    maven_coordinate: str | None = None,
    vendor_manifest: bool = False,
    authored_anchor: bool = False,
    prevalence: int = 0,
) -> CommoditySignal | None:
    """Whether ``member`` (a workspace-relative path OR a bare artifact label) is COMMODITY by a
    GENERIC signal — never a hardcoded name and never a per-kind rule.

    The library-vs-artwork call is CONTENT-primary, NAME-fallback (marc's decision): the jar's own
    self-declaration (a Maven coordinate / vendor manifest, extracted by ``java_fingerprint``) beats
    the filename, because content > filename (the artwork ``Strata-1.25.jar`` and the lib
    ``antlr-2.7.7.jar`` are filename-indistinguishable, but guava/byte-buddy SELF-DECLARE a coordinate
    and the artwork does not). Ordered strongest-first:

      1. ``prevalence-hash`` (confident) — exact whole-file SHA-256 in the goldens-seeded known-set.
      2. ``vendored-runtime`` (confident) — under an auto-opaque vendored subtree (:func:`is_under_opaque`).
      3. ``library-artifact`` via CONTENT (confident) — the jar SELF-DECLARES a published Maven
         coordinate (``maven_coordinate``) or carries a third-party vendor manifest
         (``vendor_manifest``: Implementation-Vendor / Bundle-SymbolicName / Automatic-Module-Name /
         a build-tool ``Created-By``). A coordinate that matches the WORK's own name is handled by the
         caller (exempted as authored) — so a coordinate reaching here is a genuine dependency.
      4. ``library-artifact`` via NAME (fallback) — a BARE jar (no coordinate, no vendor manifest):
         a version-named artifact filename (:func:`is_library_artifact_name`). CONFIDENT when the name
         does not match the work (an old lib too early for Maven, e.g. antlr-2.7.7), turned
         ``ambiguous`` ONLY when ``authored_anchor`` (name matches the work) — the one
         genuinely-undecidable "artist's own jar vs third-party lib" case, surfaced to the researcher.
      5. ``generated`` (confident) — a machine-generated / minified / lockfile (:func:`is_generated_file`).

    Returns the firing signal or ``None``. Conservative: an artist's hand-named ``mywork.jar`` (no
    version, no coordinate, no vendor manifest), a real runtime ENGINE label, or a plain source file
    trips nothing.
    """
    if sha256 and sha256.strip().lower() in known_hashes:
        return CommoditySignal(
            "prevalence-hash", "exact whole-file hash in the commodity known-set", "confident"
        )
    if prevalence >= PREVALENCE_MIN_WORKS:
        return CommoditySignal(
            "prevalence-hash",
            f"the same file (bytes, or name + version) occurs in {prevalence} other works of the "
            "corpus",
            "confident",
        )
    if under_opaque:
        return CommoditySignal(
            "vendored-runtime", f"under the vendored/opaque subtree '{under_opaque}'", "confident"
        )
    # CONTENT-primary: the jar's OWN self-declaration outranks the filename (a non-work coordinate
    # reaching here is a third-party dependency — the work-matching case is exempted by the caller).
    if maven_coordinate:
        return CommoditySignal(
            "library-artifact",
            f"self-declared Maven coordinate {maven_coordinate} (third-party library)",
            "confident",
        )
    if vendor_manifest:
        if authored_anchor:
            # A vendor/build manifest on a jar whose NAME matches the work is NOT a library signal on
            # its own: every gradle/maven-built jar carries a build-tool ``Created-By`` (the artist's
            # own included), and with no Maven coordinate to decide it this is the genuinely-undecidable
            # "artist's own build vs third-party lib" case — surface it, do not auto-subtract.
            name = member.rsplit("/", 1)[-1]
            return CommoditySignal(
                "library-artifact",
                f"vendor/build manifest but the name matches the work ({name}) and there is no Maven "
                "coordinate — could be the artist's own build",
                "ambiguous",
            )
        return CommoditySignal(
            "library-artifact",
            "third-party vendor manifest (Implementation-Vendor / Bundle-SymbolicName / "
            "Automatic-Module-Name / build-tool Created-By)",
            "confident",
        )
    # NAME-fallback: a BARE jar with no content self-declaration.
    name = member.rsplit("/", 1)[-1]
    if is_library_artifact_name(name):
        if authored_anchor:
            return CommoditySignal(
                "library-artifact",
                f"bare version-named jar whose name matches the work ({name}) — no Maven coordinate "
                "or vendor manifest to decide it: a plausible authored anchor, could be the artist's own",
                "ambiguous",
            )
        return CommoditySignal(
            "library-artifact",
            f"bare version-named library artifact ({name}); name does not match the work",
            "confident",
        )
    if is_generated_file(member):
        return CommoditySignal("generated", "machine-generated / minified / lockfile", "confident")
    return None
