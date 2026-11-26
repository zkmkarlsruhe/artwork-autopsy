"""Load ``runtime-catalog.yaml`` into :class:`CatalogModule` objects + the ``_fallback`` module.

This is the ONE place ``pyyaml`` is imported in the runtime engine (the catalog is DATA, charter).
The ONE source of truth is the packaged copy beside this module
(``src/autopsy/runtime/runtime-catalog.yaml``) — identical in a dev checkout and an installed
package, so dev and prod always read the same data. It parses each entry's detection signals +
payload fields, and derives the embedded-string markers + the web_html plugin-embed table the
dispatcher needs.

The result is cached per resolved path so the (cheap) parse runs once per process.
"""

from __future__ import annotations

import functools
from pathlib import Path

import yaml

from autopsy.domain.model import Confidence, Layer
from autopsy.runtime.models import CatalogModule, MagicSig, PluginEmbed

#: THE catalog DATA — the packaged sibling copy is the single source of truth (Phase 3.1: the old
#: ``docs/runtime-catalog.yaml`` duplicate drifted and is gone; docs link here instead).
_CATALOG_PATH = Path(__file__).resolve().parent / "runtime-catalog.yaml"


def _catalog_path(explicit: str | Path | None) -> Path:
    if explicit is not None:
        return Path(explicit)
    if _CATALOG_PATH.is_file():
        return _CATALOG_PATH
    raise FileNotFoundError(f"runtime-catalog.yaml not found at {_CATALOG_PATH}")


def _confidence(raw: object) -> Confidence:
    val = str(raw or "medium").strip().lower()
    return {"high": Confidence.HIGH, "medium": Confidence.MEDIUM, "low": Confidence.LOW}.get(
        val, Confidence.MEDIUM
    )


def _layer(raw: object) -> Layer:
    val = str(raw or "guest").strip().lower()
    return {"host": Layer.HOST, "guest": Layer.GUEST, "network": Layer.NETWORK}.get(
        val, Layer.GUEST
    )


def _magic(raw: object) -> list[MagicSig]:
    out: list[MagicSig] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                out.append(
                    MagicSig(
                        offset=int(item.get("offset", 0) or 0),
                        hex=str(item.get("hex", "") or ""),
                        ascii=str(item.get("ascii", "") or ""),
                        note=str(item.get("note", "") or ""),
                    )
                )
    return out


def _embedded_markers(embedded: object) -> tuple[str, ...]:
    """Flatten an entry's ``embedded_strings`` into a flat marker list for the LAYER-4 string scan.

    Pulls projector-movie markers, runtime EXE names, runtime DLL imports and identifying strings —
    the signatures that pin a PACKAGED projector/runtime EXE inside an otherwise-opaque PE.
    """
    if not isinstance(embedded, dict):
        return ()
    markers: list[str] = []
    for key, val in embedded.items():
        if key in ("html_embed", "ie_era", "heuristic"):
            continue  # html_embed is composition data, not a projector marker; heuristic is prose
        if isinstance(val, list):
            markers.extend(str(v) for v in val if v)
        elif isinstance(val, dict):
            # e.g. flash projector_trailer {at, hex, value} or director projector_movie_marker
            for sub in val.values():
                if isinstance(sub, list):
                    markers.extend(str(v) for v in sub if v)
                elif isinstance(sub, str):
                    markers.append(sub)
        elif isinstance(val, str):
            markers.append(val)
    # Drop markers that contain wildcard / fill bytes that won't appear literally ("XFIR....LPPA").
    cleaned = {m for m in markers if m and "...." not in m and "*" not in m and len(m) >= 4}
    return tuple(sorted(cleaned))


def _plugin_embeds(container: object) -> list[PluginEmbed]:
    """The web_html ``container.plugin_embeds`` table (tag → module id) for composition."""
    if not isinstance(container, dict):
        return []
    raw = container.get("plugin_embeds")
    out: list[PluginEmbed] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                out.append(
                    PluginEmbed(tag=str(item.get("tag", "")), loads=str(item.get("loads", "")))
                )
    return out


def _base_vm(era_hint: object) -> str | None:
    if isinstance(era_hint, dict):
        bv = era_hint.get("base_vm")
        return str(bv) if bv else None
    return None


def _as_step_list(raw: object) -> list[dict[str, object]]:
    if isinstance(raw, list):
        return [dict(item) for item in raw if isinstance(item, dict)]
    return []


def _str_list(raw: object) -> list[str]:
    """A list of strings from a yaml value that may be ``None`` / a non-list (defensive)."""
    if isinstance(raw, list):
        return [str(x) for x in raw if x is not None]
    return []


def _str_dict(raw: object) -> dict[str, object]:
    """A ``dict[str, object]`` from a yaml value that may be ``None`` / a non-mapping (defensive)."""
    if isinstance(raw, dict):
        return {str(k): v for k, v in raw.items()}
    return {}


def _finder_info(raw: object) -> tuple[tuple[str, str], ...]:
    """``finder_info: [{type, creator}]`` → (type, creator) OSType ``fnmatch`` patterns (case preserved)."""
    if not isinstance(raw, list):
        return ()
    return tuple(
        (str(item["type"]), str(item["creator"]))
        for item in raw
        if isinstance(item, dict) and item.get("type") and item.get("creator")
    )


def _build_module(entry: dict[str, object]) -> CatalogModule:
    era_hint = _str_dict(entry.get("era_os_hint"))
    return CatalogModule(
        id=str(entry["id"]),
        name=str(entry.get("name", entry["id"])),
        aliases=_str_list(entry.get("aliases")),
        layer=_layer(entry.get("layer")),
        extensions=[e.lower() for e in _str_list(entry.get("extensions"))],
        magic_bytes=_magic(entry.get("magic_bytes")),
        confidence=_confidence(entry.get("confidence")),
        base_vm=_base_vm(era_hint),
        era_os_hint=era_hint,
        analysis_plan=_as_step_list(entry.get("analysis_plan")),
        env_recipe=_as_step_list(entry.get("env_recipe")),
        re_runner=_str_dict(entry.get("re_runner")),
        fidelity_notes=_as_step_list(entry.get("fidelity_notes")),
        known_endpoints=_as_step_list(entry.get("known_endpoints")),
        notes=str(entry.get("notes", "") or ""),
        investigation_hints=str(entry.get("investigation_hints", "") or "").strip(),
        embedded_markers=_embedded_markers(entry.get("embedded_strings")),
        content_markers=tuple(m.lower() for m in _str_list(entry.get("content_markers"))),
        content_markers_in=tuple(m.lower() for m in _str_list(entry.get("content_markers_in"))),
        content_markers_min=int(entry.get("content_markers_min", 1) or 1),
        plugin_embeds=_plugin_embeds(entry.get("container")),
        require_magic=bool(entry.get("require_magic", False)),
        finder_info=_finder_info(entry.get("finder_info")),
    )


@functools.lru_cache(maxsize=8)
def _load_cached(path: str) -> tuple[tuple[CatalogModule, ...], CatalogModule]:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"runtime-catalog.yaml at {path} is not a mapping")
    modules = tuple(
        _build_module(entry) for entry in (raw.get("modules") or []) if isinstance(entry, dict)
    )
    fb_entry = raw.get("_fallback")
    if not isinstance(fb_entry, dict):
        raise ValueError("runtime-catalog.yaml missing the required `_fallback` module")
    fallback = _build_module(fb_entry)
    return modules, fallback


def load_catalog(
    path: str | Path | None = None,
) -> tuple[tuple[CatalogModule, ...], CatalogModule]:
    """Load the catalog → (concrete modules, the ``_fallback`` module). Cached per resolved path."""
    return _load_cached(str(_catalog_path(path)))


__all__ = ["load_catalog"]
