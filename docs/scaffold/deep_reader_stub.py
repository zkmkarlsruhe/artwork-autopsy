"""SCAFFOLD — a minimal runtime deep-reader stub (copy me to src/autopsy/reason/<runtime>.py).

This is a DOCUMENTATION skeleton, not a wired module. It shows the ``DeepReader`` contract a
runtime-specific decompiler must satisfy, and — most importantly — the **degrade-to-flagged-note**
path that keeps the deterministic pipeline green when the side-car is absent.

Add a deep-reader ONLY when a real tool recovers behaviour from this runtime's own container
(decompile bytecode → source, dump scripts, map a proprietary container). If there is no such tool,
skip the deep-reader entirely — the routing layer already emits a precise flagged note for you.

WHAT TO DO WITH THIS FILE
  1. Copy it to ``src/autopsy/reason/<runtime>.py`` and rename the class (``FooDeepReader``).
  2. Implement ``_native_findings`` (an always-on pure-Python pass, optional) and
     ``_sidecar_findings`` (shell into your decompiler side-car via ``docker exec``).
  3. Bind it in ``src/autopsy/reason/routing.py`` →
     ``build_routing_deep_reader_from_settings`` under your module ``id``.
  4. Add a side-car ``docker/<runtime>-deep-read.Dockerfile`` + compose wiring + a
     ``SidecarSettings.<runtime>_deep_read_container`` field.
  5. Mirror ``tests/test_director_deep_reader.py``: assert BOTH the degrade-to-flagged-note path
     (no side-car) and the parse path on a tiny synthetic fixture.

CONTRACT (from ``src/autopsy/domain/ports.py`` :class:`DeepReader`) + the three rules:
  * ``available`` — is a side-car configured AND reachable?
  * ``deep_read_binary(target, kb) -> list[Finding]`` — decompile/inspect ONE container.
  1. DEGRADE, NEVER CRASH — no side-car ⇒ ONE flagged ``re-deep-read`` note, never an exception.
  2. PARSE, NEVER EXECUTE the artwork — the side-car runs the DECOMPILER, not the work.
  3. NO ``pydantic_ai`` — deep-readers live in ``reason/`` but must not import the agent framework
     (``scripts/check_import_ban.py`` enforces this in CI).

Lives in ``reason/`` (the RE/MCP layer) and imports NO ``pydantic_ai``.
"""

from __future__ import annotations

import asyncio
import shlex
import shutil
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer

#: Stable module id — MUST match the catalog entry's ``id`` (the router dispatches on it).
RUNTIME_ID = "foo"
#: Human label of the decompiler this reader drives (named in the flagged note when it can't run).
DEEP_READER_TOOL = "FooDecompiler (bytecode → source)"

_SIDECAR_TIMEOUT_S = 240.0


class FooDeepReader:
    """Deep-read a ``foo`` container → Findings via FooDecompiler in a side-car (degrades safely).

    The optional pure-Python pass (``_native_findings``) always runs so a ``foo`` work yields SOME
    structural fact even with no side-car; the real decompile (``_sidecar_findings``) runs in the
    configured container and degrades to a flagged note when that container is unset/unreachable.
    """

    def __init__(self, container: str | None) -> None:
        self._container = container

    @property
    def available(self) -> bool:
        """A side-car is usable only if a container is configured AND ``docker`` is on PATH."""
        return bool(self._container) and shutil.which("docker") is not None

    async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
        findings: list[Finding] = []

        # (1) Always-on pure-Python pass — OPTIONAL. Delete if the runtime has no useful local read.
        try:
            findings += self._native_findings(target)
        except Exception as exc:  # never let a parse error crash the loop
            findings.append(self._flag(target, f"native read failed: {exc}"))

        # (2) The real decompile in the side-car — degrades to a flagged note when absent.
        if self.available:
            try:
                findings += await self._sidecar_findings(target)
            except Exception as exc:  # side-car unreachable ⇒ DEGRADE, never crash
                findings.append(self._flag(target, f"side-car unreachable: {exc}"))
        else:
            findings.append(
                self._flag(
                    target,
                    f"{DEEP_READER_TOOL} deferred — no {RUNTIME_ID} deep-read side-car "
                    f"(set sidecars.{RUNTIME_ID}_deep_read_container)",
                )
            )
        return findings

    # --- the always-on pure-Python pass (OPTIONAL) --------------------------------------------
    def _native_findings(self, target: str) -> list[Finding]:
        """Parse the container's header/structure in pure Python (no side-car). Return [] if N/A."""
        # Example shape — read a bounded head, verify the magic, emit a structural Finding:
        #
        #   with open(target, "rb") as fh:
        #       head = fh.read(64 * 1024)
        #   if head[:4] != b"FOO!":
        #       return []
        #   return [Finding(kind="dependency", layer=Layer.GUEST, summary=..., detail={...},
        #                   evidence="foo header", source_tool="foo-deep-read (native)",
        #                   confidence=Confidence.HIGH, target_path=target)]
        return []

    # --- the real decompile in the side-car ----------------------------------------------------
    async def _sidecar_findings(self, target: str) -> list[Finding]:
        """Run FooDecompiler in the side-car (``docker exec``) and turn its output into Findings."""
        assert self._container is not None
        outdir = f"/tmp/foo-{Path(target).stem}"
        src = await self._exec(
            ["sh", "-c", f"mkdir -p {outdir} && foodecompile -o {outdir} {shlex.quote(target)} && cat {outdir}/*.src"],
            check=False,
        )
        # Parse ``src`` into endpoint / referenced-file / behaviour Findings (see director.py).
        if not src.strip():
            return []
        return [
            Finding(
                kind="re-deep-read",
                layer=Layer.GUEST,
                summary=f"{Path(target).name}: decompiled by {DEEP_READER_TOOL}",
                detail={"target": Path(target).name, "runtime": RUNTIME_ID, "status": "read"},
                evidence=f"{DEEP_READER_TOOL} (side-car)",
                source_tool=f"{RUNTIME_ID}-deep-read",
                confidence=Confidence.HIGH,
                target_path=target,
            )
        ]

    async def _exec(self, argv: list[str], *, check: bool = True) -> str:
        assert self._container is not None
        proc = await asyncio.create_subprocess_exec(
            "docker",
            "exec",
            self._container,
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=_SIDECAR_TIMEOUT_S)
        except TimeoutError:
            proc.kill()
            raise
        text = stdout.decode("utf-8", "replace")
        if check and proc.returncode not in (0, None) and not text.strip():
            raise RuntimeError(
                f"{argv[0]} exited {proc.returncode}: {stderr.decode('utf-8', 'replace')[:200]}"
            )
        return text

    # --- the degrade path: ONE flagged note, never an exception --------------------------------
    def _flag(self, target: str, reason: str) -> Finding:
        return Finding(
            kind="re-deep-read",
            layer=Layer.GUEST,
            summary=f"{RUNTIME_ID} deep-read note for {Path(target).name}: {reason}",
            detail={
                "target": Path(target).name,
                "status": "flagged",  # the contract marker: deferred, not failed
                "runtime": RUNTIME_ID,
                "deep_reader": DEEP_READER_TOOL,
                "reason": reason,
            },
            evidence=f"{RUNTIME_ID}-deep-read (degraded)",
            source_tool=f"{RUNTIME_ID}-deep-read (degraded)",
            confidence=Confidence.LOW,
            target_path=target,
        )


def build_foo_deep_reader(container: str | None) -> FooDeepReader:
    """Build the deep-reader bound to its configured side-car container (or ``None``)."""
    return FooDeepReader(container)


__all__ = ["FooDeepReader", "build_foo_deep_reader"]
