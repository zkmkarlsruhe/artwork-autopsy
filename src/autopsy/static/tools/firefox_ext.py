"""Static tool: ``firefox_ext`` — Firefox/Mozilla extension (``.xpi``) analyzer (DESIGN §4).

An ``.xpi`` IS a zip. Two eras, decided by which manifest sits at the archive root:

  * LEGACY XUL/OVERLAY extension (Firefox <57, pre-2017) — ``install.rdf`` (RDF/XML), usually with
    ``chrome.manifest``, a ``chrome/`` overlay dir, optional XPCOM ``components/``, optional
    ``platform*/``/``plugins/`` NPAPI binaries. The ``em:targetApplication`` block's
    ``minVersion``/``maxVersion`` PIN the Firefox range → the period-Firefox runtime a golden
    needs. Parsed with stdlib ``xml.etree.ElementTree``; malformed RDF degrades to a note, never
    raises (parse-never-execute, DESIGN §2.2/§4).
  * WEBEXTENSION (Firefox 57+, 2017+) — ``manifest.json`` (stdlib ``json``): ``manifest_version``,
    ``name``, ``version``, ``permissions``, ``content_scripts``,
    ``browser_specific_settings.gecko.id``/``strict_min_version``/``strict_max_version``. Runs on a
    MODERN Firefox.

Both present → a hybrid/transition bundle, flagged as its own note. NPAPI plugin binaries
(``.dll``/``.so``/``.dylib`` under ``plugins/`` or ``platform*/``) are flagged separately — they pin
an even harder dependency (the plugin's own runtime), independent of which manifest era is in play.

Mirrors ``java_fingerprint``'s bounded-read / zip-bomb-safe discipline: every zip member is read
through a size-capped stream, never inflated wholesale before use.
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool

_SRC = "firefox_ext (python)"

#: Hard per-member read cap (bytes) — install.rdf/manifest.json are tiny; this is generous headroom
#: while still refusing to inflate an oversized/crafted member wholesale (zip-bomb DoS guard, mirrors
#: java_fingerprint._read_bounded).
_MEMBER_READ_CAP = 4 * 1024 * 1024  # 4 MiB

_EM_NS = "http://www.mozilla.org/2004/em-rdf#"
_RDF_NS = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
#: The Gecko/Firefox application GUID used in em:targetApplication blocks — prefer this app's
#: min/maxVersion when an install.rdf targets more than one Mozilla application.
_FIREFOX_APP_ID = "{ec8030f7-c20a-464f-9b0e-13a3a9e97384}"

#: NPAPI native-plugin binary extensions.
_NATIVE_EXTS = (".dll", ".so", ".dylib")


def _read_bounded(zf: zipfile.ZipFile, name: str, limit: int = _MEMBER_READ_CAP) -> bytes:
    """Read at most ``limit`` bytes of member ``name`` — never inflate a whole member blindly."""
    with zf.open(name) as fh:
        return fh.read(limit)


def _npapi_members(names: list[str]) -> list[str]:
    """Binary ``.dll``/``.so``/``.dylib`` members under ``plugins/`` or ``platform*/`` (NPAPI)."""
    out = []
    for n in names:
        if Path(n).suffix.lower() not in _NATIVE_EXTS:
            continue
        top = n.split("/", 1)[0].lower()
        if top == "plugins" or top.startswith("platform"):
            out.append(n)
    return out


# ---------------------------------------------------------------------------
# install.rdf (RDF/XML) — legacy XUL/overlay extensions.
# ---------------------------------------------------------------------------


def _direct_children(elem: ET.Element, local: str, ns: str = _EM_NS) -> list[ET.Element]:
    tag = f"{{{ns}}}{local}"
    return [c for c in elem if c.tag == tag]


def _direct_text(elem: ET.Element, local: str, ns: str = _EM_NS) -> str | None:
    children = _direct_children(elem, local, ns)
    if not children or children[0].text is None:
        return None
    text = children[0].text.strip()
    return text or None


def _find_root_description(root: ET.Element) -> ET.Element:
    """The top-level ``rdf:Description`` (``about="urn:mozilla:install-manifest"``), else the first."""
    tag = f"{{{_RDF_NS}}}Description"
    first: ET.Element | None = None
    for elem in root.iter(tag):
        if first is None:
            first = elem
        about = elem.get("about") or elem.get(f"{{{_RDF_NS}}}about")
        if about == "urn:mozilla:install-manifest":
            return elem
    return first if first is not None else root


def _nested_description(elem: ET.Element) -> ET.Element | None:
    return elem.find(f".//{{{_RDF_NS}}}Description")


def _target_application(desc: ET.Element) -> dict[str, str | None]:
    """Firefox's ``em:targetApplication`` min/maxVersion (prefers the Gecko app id if several)."""
    result: dict[str, str | None] = {"app_id": None, "min_version": None, "max_version": None}
    chosen: ET.Element | None = None
    for ta in _direct_children(desc, "targetApplication"):
        nested = _nested_description(ta)
        if nested is None:
            continue
        app_id = _direct_text(nested, "id")
        if chosen is None:
            chosen = nested
            result["app_id"] = app_id
        if app_id == _FIREFOX_APP_ID:
            chosen = nested
            result["app_id"] = app_id
            break
    if chosen is not None:
        result["min_version"] = _direct_text(chosen, "minVersion")
        result["max_version"] = _direct_text(chosen, "maxVersion")
    return result


def _parse_install_rdf(zf: zipfile.ZipFile, member: str) -> dict[str, object]:
    """Parse ``install.rdf`` → id/name/version + targetApplication min/maxVersion.

    Raises ``xml.etree.ElementTree.ParseError`` on malformed RDF/XML; the caller degrades that to
    a note rather than ever raising out of the tool.
    """
    data = _read_bounded(zf, member)
    root = ET.fromstring(data)  # local archive member, no DTD/external-entity resolution
    desc = _find_root_description(root)
    target_app = _target_application(desc)
    return {
        "extension_id": _direct_text(desc, "id"),
        "name": _direct_text(desc, "name"),
        "version": _direct_text(desc, "version"),
        "target_app_id": target_app["app_id"],
        "min_version": target_app["min_version"],
        "max_version": target_app["max_version"],
    }


# ---------------------------------------------------------------------------
# manifest.json — WebExtensions.
# ---------------------------------------------------------------------------


def _parse_manifest_json(zf: zipfile.ZipFile, member: str) -> dict[str, object]:
    """Parse ``manifest.json`` → manifest_version/name/version/permissions + gecko app pin.

    Raises ``ValueError`` (incl. ``json.JSONDecodeError``) on malformed/non-object JSON; the caller
    degrades that to a note rather than ever raising out of the tool.
    """
    data = _read_bounded(zf, member)
    obj = json.loads(data.decode("utf-8", "replace"))
    if not isinstance(obj, dict):
        raise ValueError("manifest.json root is not a JSON object")
    bss = obj.get("browser_specific_settings") or obj.get("applications") or {}
    gecko = bss.get("gecko") if isinstance(bss, dict) else None
    gecko = gecko if isinstance(gecko, dict) else {}
    return {
        "manifest_version": obj.get("manifest_version"),
        "name": obj.get("name"),
        "version": obj.get("version"),
        "permissions": list(obj.get("permissions") or []),
        "content_scripts": list(obj.get("content_scripts") or []),
        "extension_id": gecko.get("id"),
        "min_version": gecko.get("strict_min_version"),
        "max_version": gecko.get("strict_max_version"),
    }


# ---------------------------------------------------------------------------
# Findings.
# ---------------------------------------------------------------------------


def _degraded_note(target: str, name: str, reason: str) -> Finding:
    return Finding(
        kind="note",
        layer=Layer.GUEST,
        summary=f"{name}: {reason}",
        detail={"target": name, "reason": reason},
        evidence="firefox_ext (degraded)",
        source_tool=_SRC,
        confidence=Confidence.LOW,
        target_path=target,
    )


def _hybrid_finding(target: str, name: str) -> Finding:
    return Finding(
        kind="note",
        layer=Layer.GUEST,
        summary=f"{name}: hybrid xpi — both install.rdf and manifest.json present "
        "(transition-era bundle)",
        detail={"from": name, "hybrid": True, "via": "hybrid-manifest-detection"},
        evidence="install.rdf + manifest.json both present at xpi root",
        source_tool=_SRC,
        confidence=Confidence.MEDIUM,
        target_path=target,
    )


def _xul_runtime_finding(target: str, name: str, rdf: dict[str, object]) -> Finding:
    min_v, max_v = rdf.get("min_version"), rdf.get("max_version")
    target_fx = f"{min_v or '?'}-{max_v or '?'}"
    summary = f"{name}: legacy XUL/overlay extension"
    if min_v or max_v:
        summary += f" — pins period Firefox {target_fx}"
    conf = Confidence.HIGH if rdf.get("extension_id") and (min_v or max_v) else Confidence.MEDIUM
    return Finding(
        kind="runtime",
        layer=Layer.GUEST,
        summary=summary,
        detail={
            "module_id": "firefox_extension",
            "era": "xul-overlay",
            "extension_id": rdf.get("extension_id"),
            "name": rdf.get("name"),
            "version": rdf.get("version"),
            "target_firefox": target_fx,
            "target_app_id": rdf.get("target_app_id"),
            "via": "install-rdf",
        },
        evidence="install.rdf em:id/name/version + em:targetApplication min/maxVersion",
        source_tool=_SRC,
        confidence=conf,
        target_path=target,
    )


def _xul_dependency_finding(target: str, name: str, names: list[str], npapi: list[str]) -> Finding:
    chrome_manifest = "chrome.manifest" in names
    components = sorted(n for n in names if n.startswith("components/"))
    chrome_files = sorted(n for n in names if n.startswith("chrome/"))
    detail: dict[str, object] = {
        "from": name,
        "module_id": "firefox_extension",
        "era": "xul-overlay",
        "chrome_manifest": chrome_manifest,
        "components": components,
        "chrome_overlay_files": chrome_files[:200],
        "npapi_binaries": npapi,
        "via": "xul-overlay-surface",
    }
    bits = [f"{len(components)} XPCOM component(s)"]
    if npapi:
        bits.append(f"{len(npapi)} NPAPI native plugin binary(ies)")
    conf = Confidence.HIGH if (chrome_manifest or components or npapi) else Confidence.MEDIUM
    return Finding(
        kind="dependency",
        layer=Layer.GUEST,
        summary=f"{name}: XUL/overlay surface — {', '.join(bits)}",
        detail=detail,
        evidence="chrome.manifest / components// / plugins// zip namelist",
        source_tool=_SRC,
        confidence=conf,
        target_path=target,
    )


def _webextension_runtime_finding(target: str, name: str, manifest: dict[str, object]) -> Finding:
    min_v, max_v = manifest.get("min_version"), manifest.get("max_version")
    target_fx = f"{min_v or '57'}-{max_v or 'latest'}"
    mv = manifest.get("manifest_version")
    summary = f"{name}: WebExtension (manifest_version {mv}) — modern Firefox"
    conf = Confidence.HIGH if mv is not None else Confidence.MEDIUM
    return Finding(
        kind="runtime",
        layer=Layer.GUEST,
        summary=summary,
        detail={
            "module_id": "firefox_extension",
            "era": "webextension",
            "extension_id": manifest.get("extension_id"),
            "name": manifest.get("name"),
            "version": manifest.get("version"),
            "target_firefox": target_fx,
            "manifest_version": mv,
            "via": "manifest-json",
        },
        evidence="manifest.json manifest_version/name/version + browser_specific_settings.gecko",
        source_tool=_SRC,
        confidence=conf,
        target_path=target,
    )


def _webextension_dependency_finding(
    target: str, name: str, manifest: dict[str, object], npapi: list[str]
) -> Finding:
    permissions = manifest.get("permissions")
    permissions = permissions if isinstance(permissions, list) else []
    content_scripts = manifest.get("content_scripts")
    content_scripts = content_scripts if isinstance(content_scripts, list) else []
    detail: dict[str, object] = {
        "from": name,
        "module_id": "firefox_extension",
        "era": "webextension",
        "permissions": permissions,
        "content_scripts_count": len(content_scripts),
        "npapi_binaries": npapi,
        "via": "webextension-manifest",
    }
    bits = [f"{len(permissions)} permission(s)"]
    if npapi:
        bits.append(f"{len(npapi)} NPAPI native plugin binary(ies)")
    return Finding(
        kind="dependency",
        layer=Layer.GUEST,
        summary=f"{name}: WebExtension deps — {', '.join(bits)}",
        detail=detail,
        evidence="manifest.json permissions / content_scripts",
        source_tool=_SRC,
        confidence=Confidence.HIGH,
        target_path=target,
    )


# ---------------------------------------------------------------------------
# The tool.
# ---------------------------------------------------------------------------


@register_tool(
    name="firefox_ext",
    phases=(1, 3),
    handles_ext=(".xpi",),
    handles_mime=("application/x-xpinstall",),
    description="Firefox/Mozilla extension (.xpi): manifest parse, era (XUL vs WebExtension), "
    "permissions, NPAPI deps.",
)
def firefox_ext(target: str, context: IntakeReport) -> list[Finding]:
    """Fingerprint a ``.xpi`` from bytes → era + dependency Findings (never executes, never crashes)."""
    p = Path(target)
    name = p.name
    if not p.is_file():
        return []
    try:
        if not zipfile.is_zipfile(target):
            return [_degraded_note(target, name, "not a valid zip / .xpi archive")]

        with zipfile.ZipFile(target) as zf:
            names = zf.namelist()
            has_rdf = "install.rdf" in names
            has_manifest = "manifest.json" in names

            if not has_rdf and not has_manifest:
                return [
                    _degraded_note(
                        target, name, "neither install.rdf nor manifest.json found at xpi root"
                    )
                ]

            rdf_info: dict[str, object] | None = None
            rdf_error: str | None = None
            if has_rdf:
                try:
                    rdf_info = _parse_install_rdf(zf, "install.rdf")
                except ET.ParseError as exc:
                    rdf_error = str(exc)

            manifest_info: dict[str, object] | None = None
            manifest_error: str | None = None
            if has_manifest:
                try:
                    manifest_info = _parse_manifest_json(zf, "manifest.json")
                except (ValueError, UnicodeDecodeError) as exc:
                    manifest_error = str(exc)

            npapi = _npapi_members(names)
            findings: list[Finding] = []
            if has_rdf and has_manifest:
                findings.append(_hybrid_finding(target, name))

            # WebExtension manifest wins when present: it is what a modern Firefox actually
            # executes, even if a legacy install.rdf is also bundled (hybrid/transition xpi).
            if manifest_info is not None:
                findings.append(_webextension_runtime_finding(target, name, manifest_info))
                findings.append(
                    _webextension_dependency_finding(target, name, manifest_info, npapi)
                )
            elif rdf_info is not None:
                findings.append(_xul_runtime_finding(target, name, rdf_info))
                findings.append(_xul_dependency_finding(target, name, names, npapi))
            else:
                reason = manifest_error or rdf_error or "manifest present but unparseable"
                findings.append(_degraded_note(target, name, f"manifest parse failed: {reason}"))
            return findings
    except Exception as exc:  # a corrupt/hostile artifact must never fatal the static pass
        return [
            Finding(
                kind="note",
                layer=Layer.GUEST,
                summary=f"{name}: firefox_ext could not parse ({exc})",
                detail={"target": name, "reason": str(exc)},
                evidence="firefox_ext (degraded)",
                source_tool=_SRC,
                confidence=Confidence.LOW,
                target_path=target,
            )
        ]
