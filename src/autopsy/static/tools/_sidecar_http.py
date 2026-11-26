"""Side-car HTTP seam — the ONE place ``httpx`` lives for the static side-car tools.

The JVM-heavy side-cars (``validate``/JHOVE, ``extract_meta``/Tika) run as optional docker-compose
services the slim worker reaches over HTTP (ENGINEERING.md "Container"). They will frequently NOT
be running locally, so every call is guarded: when a side-car is unreachable (connection / timeout /
protocol error) the request DEGRADES to ``None`` and the caller turns that into a flagged/empty
result — the pipeline never crashes on an optional seam (charter's "degrade gracefully").

Consolidating ``httpx`` here means an ``httpx`` major bump (0.28 → 1.0) is a one-file change and the
package can import-ban ``httpx`` everywhere else. Callers get a neutral :class:`SidecarResponse`
(status + decoded JSON), never an ``httpx`` type; the single ``httpx.HTTPError`` guard lives below.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass

import httpx

# Ceiling on what a side-car reply may buffer into worker RAM. These are JSON metadata
# seams (JHOVE/Tika results) — 64 MiB is far above any honest reply; a bigger one degrades
# to ``json=None`` exactly like a junk body.
_MAX_RESPONSE_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class SidecarResponse:
    """A side-car HTTP reply, decoupled from the underlying client.

    ``status_code`` is the raw HTTP status; ``json`` is the decoded JSON body, or ``None`` when the
    body is absent / not valid JSON (callers already treat a non-container body as "degrade").
    """

    status_code: int
    json: object | None

    @property
    def ok(self) -> bool:
        """``True`` for a non-error status (mirrors ``httpx``'s ``raise_for_status`` boundary)."""
        return self.status_code < 400


def _request(
    method: str,
    url: str,
    *,
    timeout: float,
    headers: Mapping[str, str] | None = None,
    files: Mapping[str, tuple[str, bytes]] | None = None,
    params: Mapping[str, str] | None = None,
    content: bytes | None = None,
) -> SidecarResponse | None:
    """Issue one side-car request — the ONE place ``httpx`` is constructed + the ONE error guard.

    The body seam is spelled as explicit, ``httpx``-typed keyword args (``files`` for multipart,
    ``params`` for the query string, ``content`` for a raw byte body) — exactly one is set per
    caller — so the call type-checks instead of splatting an untyped ``**kwargs``.

    Returns a neutral :class:`SidecarResponse`, or ``None`` when the side-car is unreachable
    (connection / timeout / protocol error). A body that is not valid JSON degrades to ``json=None``
    rather than raising, matching the tools' original "empty on junk" handling.
    """
    try:
        with (
            httpx.Client(timeout=timeout) as client,
            client.stream(
                method,
                url,
                headers=headers,
                files=files,
                params=params,
                content=content,
            ) as resp,
        ):
            status_code = resp.status_code
            buf = bytearray()
            for chunk in resp.iter_bytes():
                buf += chunk
                if len(buf) > _MAX_RESPONSE_BYTES:
                    # an over-cap body degrades like a junk body — flagged, never buffered
                    return SidecarResponse(status_code=status_code, json=None)
    except httpx.HTTPError:
        return None
    try:
        payload: object | None = json.loads(bytes(buf))
    except ValueError:
        payload = None
    return SidecarResponse(status_code=status_code, json=payload)


def post(
    url: str,
    *,
    files: Mapping[str, tuple[str, bytes]],
    timeout: float,
    headers: Mapping[str, str] | None = None,
) -> SidecarResponse | None:
    """POST a multipart body (``files=``) to a side-car; ``None`` if unreachable."""
    return _request("POST", url, files=files, timeout=timeout, headers=headers)


def get(
    url: str,
    *,
    params: Mapping[str, str],
    timeout: float,
    headers: Mapping[str, str] | None = None,
) -> SidecarResponse | None:
    """GET a side-car endpoint with query ``params``; ``None`` if unreachable."""
    return _request("GET", url, params=params, timeout=timeout, headers=headers)


def put(
    url: str,
    *,
    content: bytes,
    timeout: float,
    headers: Mapping[str, str] | None = None,
) -> SidecarResponse | None:
    """PUT raw ``content`` bytes to a side-car; ``None`` if unreachable."""
    return _request("PUT", url, content=content, timeout=timeout, headers=headers)
