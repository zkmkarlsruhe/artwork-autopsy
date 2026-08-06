"""The neutral ``CodeFact`` the analyzers emit — the boundary BEFORE the autopsy ``Finding``.

Kept separate from the façade so the analyzers can import it without a cycle. A ``CodeFact`` is a
language-agnostic statement ("this member is a front-controller routing on ``$_GET['m']``"); the
façade (``codesem.facade``) converts a list of them into finished ``Finding`` objects at the domain
boundary. No framework import.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class CodeFact:
    """One semantic fact recovered from a source member.

    ``kind`` drives the Finding kind + the analyst lead bucket:
      * ``control-flow``     — a dispatcher / front-controller (routing table in ``detail``);
      * ``exec-sink``        — a shell/command-execution sink (command + argv script in ``detail``);
      * ``fetch-mechanism``  — HOW content is fetched (lynx/wget/curl scrape, SOAP client);
      * ``remote-include``   — an ``include``/``require`` of a URL/constructed arg (RFI);
      * ``runtime-constraint``— a removed/deprecated feature → interpreter-version ceiling;
      * ``behavior``         — a defining behaviour (curation / telemetry / auth).
    """

    kind: str
    summary: str
    detail: dict[str, object] = field(default_factory=dict)
    evidence: str = ""
    line: int = 0
    layer: str = "guest"  # guest | network | host
    confidence: str = "medium"  # high | medium | low
    #: local member references this fact implies (dispatcher handlers) → folded into reads edges.
    references: tuple[str, ...] = ()


__all__ = ["CodeFact"]
