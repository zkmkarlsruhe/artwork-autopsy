"""Static tool: ``validate`` — format validity / well-formedness via the **JHOVE** side-car (DESIGN §4).

JHOVE is JVM-heavy, so it runs as a docker-compose **side-car service**, NOT baked into the slim
worker image (ENGINEERING.md "Container"). This tool reaches it over HTTP and turns JHOVE's
per-file validation verdict (format, version, ``status`` = well-formed / valid, profiles,
messages) into evidence-linked ``Finding`` objects (``layer=GUEST``). JHOVE is run once per file
to dodge its multi-file single-JSON quirk (DESIGN §4 ``validate`` row).

The side-car URL is read from config — ``settings.sidecars.jhove_url`` (NEVER hardcoded). The
service will frequently NOT be running locally, so the HTTP call is guarded with a short timeout:
when JHOVE is unreachable (or no URL is configured) the tool DEGRADES to an empty result
(returns ``[]``) rather than crashing the pipeline.

Phase 3 tool (DESIGN §4 "Phase" column — deeper validation in the plan-driven round). Parse-only.
"""

from __future__ import annotations

from pathlib import Path

from autopsy.config import get_settings
from autopsy.domain.model import Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool
from autopsy.static.tools import _sidecar_http

#: Short timeout — the side-car is optional and often down locally; fail fast, degrade to empty.
_TIMEOUT_S = 10.0
#: JHOVE source-tool label for provenance (DESIGN §6 — name the tool that produced each value).
_SOURCE_TOOL = "jhove (validate side-car)"


def _jhove_base_url() -> str | None:
    """The configured JHOVE side-car base URL (``settings.sidecars.jhove_url``), or ``None``."""
    return get_settings().sidecars.jhove_url


def _request_validation(base_url: str, path: Path) -> dict[str, object] | None:
    """POST the file to the JHOVE side-car (with a GET-by-path fallback); return parsed JSON.

    Degrades to ``None`` on any connection/timeout/HTTP/JSON error — the side-car will often not
    be running locally. The exact REST shape is service-defined; we POST the bytes as multipart
    and, if that is rejected, GET with a ``?file=`` query so either common side-car wiring works.
    """
    url = base_url.rstrip("/") + "/validate"
    try:
        data = path.read_bytes()
    except OSError:
        return None

    resp = _sidecar_http.post(
        url,
        files={"file": (path.name, data)},
        headers={"Accept": "application/json"},
        timeout=_TIMEOUT_S,
    )
    if resp is not None and resp.status_code in (404, 405):  # POST not wired -> try GET-by-path.
        resp = _sidecar_http.get(
            url,
            params={"file": str(path)},
            headers={"Accept": "application/json"},
            timeout=_TIMEOUT_S,
        )
    if resp is None or not resp.ok:  # unreachable side-car or HTTP error -> degrade.
        return None

    payload = resp.json
    if not isinstance(payload, dict):
        return None
    return payload


def _first_repinfo(payload: dict[str, object]) -> dict[str, object]:
    """Pull the per-file record out of JHOVE's JSON envelope (``jhove.repInfo[0]`` or flat)."""
    jhove = payload.get("jhove")
    if isinstance(jhove, dict):
        rep = jhove.get("repInfo")
        if isinstance(rep, list) and rep and isinstance(rep[0], dict):
            return rep[0]
        if isinstance(rep, dict):
            return rep
    rep_info = payload.get("repInfo")
    if isinstance(rep_info, list) and rep_info and isinstance(rep_info[0], dict):
        return rep_info[0]
    return payload


@register_tool(
    name="validate",
    phases=(3,),
    handles_ext=(),
    handles_mime=(),
    description="JHOVE side-car: format-validity / well-formedness over HTTP.",
)
def validate(target: str, context: IntakeReport) -> list[Finding]:
    """Validate ``target`` for format well-formedness/validity via the JHOVE side-car.

    Returns a single ``validity`` ``Finding`` carrying JHOVE's ``status`` (well-formed / valid),
    detected format/version, profiles, and messages. DEGRADES to ``[]`` when the side-car URL is
    not configured, the file is unreadable, or the service is unreachable.
    """
    base_url = _jhove_base_url()
    if not base_url:
        return []

    path = Path(target)
    payload = _request_validation(base_url, path)
    if payload is None:
        return []

    rep = _first_repinfo(payload)
    fmt = str(rep.get("format", "") or "unknown")
    version = str(rep.get("version", "") or "")
    status = str(rep.get("status", "") or "unknown")
    profiles = rep.get("profiles") if isinstance(rep.get("profiles"), list) else []
    messages = rep.get("messages") if isinstance(rep.get("messages"), list) else []

    fmt_label = f"{fmt} {version}".strip()
    return [
        Finding(
            kind="validity",
            layer=Layer.GUEST,
            summary=f"jhove validation of {path.name}: {status} ({fmt_label})",
            detail={
                "format": fmt,
                "version": version,
                "status": status,
                "profiles": profiles,
                "messages": messages,
            },
            evidence=f"jhove status={status} format={fmt_label}",
            source_tool=_SOURCE_TOOL,
            target_path=target,
        )
    ]
