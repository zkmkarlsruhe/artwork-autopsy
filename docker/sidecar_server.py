"""Generic OpenAPI-specced deep-read side-car server (runs INSIDE each RE side-car image).

One stateless FastAPI app fronts a decompiler (ProjectorRays / FFDec / JADX / ilspycmd /
AssetRipper). The caller POSTs an artifact to ``/decompile`` and gets the tool's output tree back
as a tar stream — NO shared ``/state`` mount, NO ``docker exec``, no host==container path
assumption (the coupling that silently hid a Japanese Director work's Lingo when the workspace wasn't at ``/state``).

Deliberately dependency-light: ``fastapi`` / ``uvicorn`` / ``python-multipart`` + stdlib only. It
does NOT import ``autopsy`` — it ships in the side-car image, not the worker. The ONLY per-runtime
code is ``_ARGV`` (how each tool is invoked); everything else — upload → per-request tempdir → run
→ tar → cleanup — is shared. Selected by env ``AUTOPSY_SIDECAR_RUNTIME``.

OpenAPI is the contract: typed Pydantic models → a full schema at ``/openapi.json`` (+ ``/docs``),
dumped to the committed ``docker/sidecar-openapi.json`` and drift-gated in CI.
"""

from __future__ import annotations

import asyncio
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, BinaryIO

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

RUNTIME = os.environ.get("AUTOPSY_SIDECAR_RUNTIME", "director")
#: How many heavy decompiles may run at once (a 300 MB projector must not fork N in parallel).
MAX_CONCURRENCY = int(os.environ.get("AUTOPSY_SIDECAR_MAX_CONCURRENCY", "2"))
#: Per-tool wall-clock budget (seconds); matches the reader-side client timeout minus margin.
TOOL_TIMEOUT_S = float(os.environ.get("AUTOPSY_SIDECAR_TIMEOUT_S", "240"))
MAX_UPLOAD_BYTES = int(os.environ.get("AUTOPSY_SIDECAR_MAX_BYTES", str(512 * 1024**2)))

_sem = asyncio.Semaphore(MAX_CONCURRENCY)

#: Authored-layer caps (mirror the reader-side inventory caps): total entries + files walked + text.
_AUTHORED_CAP = 200
_AUTHORED_FILES_CAP = 4000
_AUTHORED_TEXT_CAP = 2000
#: Legacy-encoding ladder for FORMAT-metadata bytes (cast/symbol names, assembly strings). The
#: side-car decodes at source so autopsy always receives valid UTF-8 (design §3). ``latin-1`` never
#: raises, so it is the guaranteed backstop.
_DECODE_LADDER = ("utf-8", "cp932", "euc-jp", "mac_roman", "latin-1")


def _decode(b: bytes) -> str:
    """Best-effort decode of a legacy byte string to a valid UTF-8 ``str`` (design §3 ladder)."""
    for enc in _DECODE_LADDER:
        try:
            return b.decode(enc)
        except UnicodeDecodeError:
            continue
    return b.decode("latin-1", "replace")  # unreachable: latin-1 accepts any byte


def _director_argv(inp: Path, out: Path) -> tuple[list[list[str]], Callable[[str], str]]:
    """ProjectorRays: a ``version`` probe then the decompile-to-``out`` (both ARGV, never ``sh -c``)."""
    return (
        [
            ["projectorrays", "version", str(inp)],
            [
                "projectorrays",
                "decompile",
                str(inp),
                "--dump-scripts",
                "--dump-json",
                "-o",
                str(out),
            ],
        ],
        lambda first: first.strip(),  # version = the first command's stdout
    )


def _flash_argv(inp: Path, out: Path) -> tuple[list[list[str]], Callable[[str], str]]:
    """JPEXS FFDec: export the recovered ActionScript (``.as``) tree. No version probe."""
    return ([["ffdec", "-export", "script", str(out), str(inp)]], lambda _first: "")


def _dotnet_argv(inp: Path, out: Path) -> tuple[list[list[str]], Callable[[str], str]]:
    """ilspycmd: IL → C# (``.cs``) into ``out``. No version probe."""
    return ([["ilspycmd", "-o", str(out), str(inp)]], lambda _first: "")


def _unity_argv(inp: Path, out: Path) -> tuple[list[list[str]], Callable[[str], str]]:
    """AssetRipper over the bundle ROOT (``inp`` is the extracted input DIRECTORY — unity uploads a
    tar of the player + ``*_Data``, expanded server-side) → the exported asset/script tree."""
    return ([["AssetRipper", str(inp), "-o", str(out)]], lambda _first: "")


#: runtime id -> (argv builder) for the FLAT (one input → one/few commands) runtimes. java is a
#: BRANCHING chain handled by ``_java_decompile``.
_ARGV: dict[str, Callable[[Path, Path], tuple[list[list[str]], Callable[[str], str]]]] = {
    "director": _director_argv,
    "flash": _flash_argv,
    "dotnet": _dotnet_argv,
    "unity": _unity_argv,
}

#: Runtimes whose INPUT is a directory tree — the client uploads a tar, the server expands it and
#: passes the extracted directory to the argv builder (instead of a single artifact file).
_TAR_INPUT: frozenset[str] = frozenset({"unity"})


# ---------------------------------------------------------------------------
# Authored-layer extraction (design §3/§4): FORMAT METADATA the decompiler already knows
# structurally — assembly company/copyright, symbol/scene/class NAMES — decoded to UTF-8 at source
# and handed to autopsy as ``[{"kind","text","member","lang"?}]``. NOT source comments (codesem's
# job). NOT director (its authored layer is codesem + the cast inventory). One small local pass per
# tool, dispatched like ``_ARGV``; a new runtime adds its pass here, zero edits to autopsy.
# ---------------------------------------------------------------------------


def _authored(kind: str, text: str, member: str) -> dict:
    """One bounded, UTF-8 authored entry (empty text → caller drops it)."""
    return {"kind": kind, "text": text[:_AUTHORED_TEXT_CAP], "member": member}


def _quoted(line: str) -> str:
    """The value between the first and last double-quote on ``line`` (naive but readable — attribute
    strings rarely embed a bare ``"``)."""
    if line.count('"') < 2:
        return ""
    return line.split('"', 1)[1].rsplit('"', 1)[0].strip()


#: .NET assembly-metadata attribute → authored ``kind`` (ilspycmd writes these in ``AssemblyInfo.cs``).
_DOTNET_ATTRS = {
    "AssemblyCompany": "author",
    "AssemblyCopyright": "copyright",
    "AssemblyTrademark": "copyright",
    "AssemblyDescription": "description",
}


def _dotnet_authored(out: Path) -> list[dict]:
    """ilspycmd C# tree → ``[assembly: AssemblyCompany("…")]`` style metadata values. A plain line
    scan (this is the side-car, not codesem) over the decompiled ``.cs`` — no AST needed for a
    top-level assembly attribute."""
    found: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for cs in sorted(out.rglob("*.cs"))[:_AUTHORED_FILES_CAP]:
        try:
            text = _decode(cs.read_bytes())
        except OSError:
            continue
        member = str(cs.relative_to(out))
        for line in text.splitlines():
            if "assembly:" not in line:
                continue
            for attr, kind in _DOTNET_ATTRS.items():
                if attr in line and (val := _quoted(line)) and (kind, val) not in seen:
                    seen.add((kind, val))
                    found.append(_authored(kind, val, member))
                    if len(found) >= _AUTHORED_CAP:
                        return found
    return found


def _flash_authored(out: Path) -> list[dict]:
    """FFDec ``-export script`` tree → the exported ActionScript CLASS names (each ``.as`` path IS the
    author-defined symbol/class name). FFDec's script export carries no ``metadata`` tag / font names
    (those need ``-export metadata,fonts``, which the sidecar does not request) — so only the symbol
    names are honestly available here."""
    found: list[dict] = []
    seen: set[str] = set()
    for f in sorted(out.rglob("*.as"))[:_AUTHORED_FILES_CAP]:
        member = str(f.relative_to(out))
        name = member[:-3].replace("/", ".")  # path → dotted class name
        if name and name not in seen:
            seen.add(name)
            found.append(_authored("name", name, member))
            if len(found) >= _AUTHORED_CAP:
                break
    return found


#: AssetRipper export globs whose file STEM is an author-defined name (scene / script / asset).
_UNITY_NAME_GLOBS = ("*.unity", "*.cs", "*.asset", "*.prefab")


def _unity_authored(out: Path) -> list[dict]:
    """AssetRipper project tree → scene / script / asset NAMES (the author named these in the Editor).
    The file stem is the name; the relative path is the citation member."""
    found: list[dict] = []
    seen: set[str] = set()
    for pat in _UNITY_NAME_GLOBS:
        for f in sorted(out.rglob(pat))[:_AUTHORED_FILES_CAP]:
            member = str(f.relative_to(out))
            name = f.stem
            if name and name not in seen:
                seen.add(name)
                found.append(_authored("name", name, member))
                if len(found) >= _AUTHORED_CAP:
                    return found
    return found


def _java_authored(jar: Path) -> list[dict]:
    """JAR ``META-INF/MANIFEST.MF`` → vendor/title/author strings. Reads the INPUT jar's manifest (the
    authored metadata is in the archive, not the decompiled ``out`` tree) — no re-decompile."""
    if not zipfile.is_zipfile(jar):
        return []
    try:
        with zipfile.ZipFile(jar) as zf:
            if "META-INF/MANIFEST.MF" not in zf.namelist():
                return []
            text = _decode(zf.read("META-INF/MANIFEST.MF"))
    except (OSError, zipfile.BadZipFile):
        return []
    found: list[dict] = []
    seen: set[str] = set()
    wanted = ("Implementation-Vendor", "Implementation-Title", "Specification-Vendor", "Built-By")
    for line in text.splitlines():
        key, _, val = line.partition(":")
        val = val.strip()
        if key.strip() in wanted and val and val not in seen:
            seen.add(val)
            found.append(_authored("author", val, "META-INF/MANIFEST.MF"))
    return found[:_AUTHORED_CAP]


#: runtime id -> post-decompile authored extractor over the tool's OUT tree (dispatched like
#: ``_ARGV``). java is not here: its authored source is the INPUT jar manifest, folded in
#: ``_java_decompile`` (which holds ``inp``); director is intentionally absent (codesem owns it).
_AUTHORED: dict[str, Callable[[Path], list[dict]]] = {
    "dotnet": _dotnet_authored,
    "flash": _flash_authored,
    "unity": _unity_authored,
}

# Decompiler jars/bins as installed in the java-deep-read image (mirror reason/java.py constants).
_CFR_JAR = "/opt/cfr/cfr.jar"
_VINEFLOWER_JAR = "/opt/vineflower/vineflower.jar"
_PROCYON_JAR = "/opt/procyon/procyon.jar"


def _java_decompile(inp: Path, out: Path, options: dict) -> tuple[str, str, dict]:
    """The java decompiler CHAIN, server-side (upload the jar ONCE): jdeps + CFR → Vineflower →
    Procyon → jadx(if obfuscated) → Krakatau(disasm last resort). Writes each tool's tree under
    ``out`` (src/ src-vineflower/ src-procyon/ src-jadx/ disasm/); returns (version, log, extra) with
    the jdeps stdout in ``extra`` so the client parses it host-side. The obfuscated + cfr-empty
    branch decisions live here (the client used to make them over docker exec)."""
    obf = bool(options.get("obfuscated"))
    logs: list[str] = []

    def step(argv: list[str]) -> None:
        logs.append(_run(argv)[0])

    jdeps = _run(["jdeps", "-verbose:class", str(inp)])[0]
    src = out / "src"
    step(["java", "-jar", _CFR_JAR, str(inp), "--outputdir", str(src)])
    cfr_n = sum(1 for _ in src.rglob("*.java")) if src.exists() else 0
    step(["java", "-jar", _VINEFLOWER_JAR, str(inp), str(out / "src-vineflower")])
    step(["java", "-jar", _PROCYON_JAR, "-jar", str(inp), "-o", str(out / "src-procyon")])
    if obf:
        step(["jadx", "--no-res", "-d", str(out / "src-jadx"), str(inp)])
    if obf or cfr_n == 0:
        step(["krak2", "dis", "--out", str(out / "disasm"), str(inp)])
    return "", "\n".join(logs), {"jdeps": jdeps, "authored": _java_authored(inp)}


class HealthResponse(BaseModel):
    ok: bool
    runtime: str
    tool_version: str = ""


app = FastAPI(
    title=f"artwork-autopsy {RUNTIME} deep-read side-car",
    version="1.0.0",
    summary="Stateless decompile side-car: POST an artifact, get its recovered source tree as a tar.",
)


def _run(argv: list[str]) -> tuple[str, int]:
    """Run one tool argv, bounded; return ``(stdout_text, returncode)``. Never raises on tool failure
    (a non-zero decompiler that still emitted useful output must not sink the request)."""
    proc = subprocess.run(
        argv,
        capture_output=True,
        timeout=TOOL_TIMEOUT_S,
    )
    return proc.stdout.decode("utf-8", "replace"), proc.returncode


def _check_upload_size(size: int) -> None:
    if size > MAX_UPLOAD_BYTES:
        raise HTTPException(413, f"upload exceeds the {MAX_UPLOAD_BYTES}-byte limit")


def _stage_upload(upload: BinaryIO, filename: str, work: Path) -> Path:
    name = Path(filename).name
    if name in {"", ".", ".."} or "\0" in name:
        raise HTTPException(422, "invalid artifact filename")
    # Keep arbitrary basenames separate from the tool's own "in" and "out" directories.
    inp = work / "upload" / name
    inp.parent.mkdir()
    size = 0
    with inp.open("wb") as dest:
        while chunk := upload.read(1024 * 1024):
            size += len(chunk)
            _check_upload_size(size)
            dest.write(chunk)
    return inp


def _decompile_sync(
    runtime: str, upload: BinaryIO, filename: str, options: dict
) -> tuple[bytes, str, str, str, dict]:
    """Blocking: stage the upload in a tempdir, run the runtime's tools, tar the output tree.

    Returns ``(tar_bytes, version, log, status, extra)``. ``status`` is ``"ok"`` when a tool wrote any
    output, else ``"empty"`` (a valid-but-scriptless artifact — not an error). ``extra`` carries
    runtime-specific meta (java's jdeps stdout). The tempdir (holding the artifact + any huge
    intermediates) is deleted on the way out; nothing touches a shared mount.
    """
    if runtime != "java" and runtime not in _ARGV:
        raise HTTPException(500, f"no handler for runtime {runtime!r}")
    work = Path(tempfile.mkdtemp(prefix=f"sidecar-{runtime}-"))
    try:
        inp = _stage_upload(upload, filename, work)
        if runtime in _TAR_INPUT:  # the upload is a tar of an input DIRECTORY — expand it
            archive = inp
            inp = work / "in"
            inp.mkdir()
            with tarfile.open(archive, mode="r") as tar:
                for m in tar.getmembers():
                    dest = (inp / m.name).resolve()
                    if os.path.commonpath([str(dest), str(inp.resolve())]) == str(inp.resolve()):
                        tar.extract(m, inp, filter="data")
        out = work / "out"
        out.mkdir()
        extra: dict = {}
        if runtime == "java":
            version, log, extra = _java_decompile(inp, out, options)
        else:
            commands, version_of = _ARGV[runtime](inp, out)
            logs: list[str] = []
            version = ""
            for i, argv in enumerate(commands):
                text, _rc = _run(argv)
                logs.append(text)
                if i == 0:
                    version = version_of(text)
            log = "\n".join(logs)
        produced = [p for p in out.rglob("*") if p.is_file()]
        status = "ok" if produced else "empty"
        # Format-metadata authored layer (design §3): a per-tool pass over the OUT tree, UTF-8 at
        # source. java/director fold their own (manifest / codesem), so they're absent from _AUTHORED.
        if runtime in _AUTHORED:
            extra["authored"] = _AUTHORED[runtime](out)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            for p in produced:
                tar.add(p, arcname=str(p.relative_to(out)))
        return buf.getvalue(), version, log, status, extra
    finally:
        shutil.rmtree(work, ignore_errors=True)


@app.get("/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    version = ""
    if RUNTIME == "director" and shutil.which("projectorrays"):
        lines = _run(["projectorrays", "version"])[0].strip().splitlines()
        version = lines[0] if lines else ""
    return HealthResponse(ok=True, runtime=RUNTIME, tool_version=version)


@app.post(
    "/decompile",
    responses={
        200: {"content": {"application/x-tar": {}}},
        413: {"description": "artifact exceeds upload byte limit"},
        422: {"description": "not this format"},
    },
    response_class=StreamingResponse,
)
async def decompile(
    request: Request,
    file: Annotated[UploadFile, File(description="the artifact bytes to decompile")],
    filename: Annotated[
        str, Form(description="original artifact name (tools may key on extension)")
    ] = "",
    options: Annotated[
        str, Form(description="optional per-runtime JSON, e.g. {'obfuscated':true}")
    ] = "{}",
) -> StreamingResponse:
    """Decompile the uploaded artifact; return its recovered source tree as an ``application/x-tar``
    stream. ``X-Sidecar-Version`` / ``X-Sidecar-Status`` ride in headers; the (multiline) tool log
    is a ``_meta.json`` member at the tar root."""
    if file.size is not None:
        _check_upload_size(file.size)
    # FastAPI maps an explicitly empty form field to its default. Only omission uses the part name.
    if not filename and "filename" not in await request.form():
        filename = file.filename or ""
    try:
        opts = json.loads(options or "{}")
    except ValueError as exc:
        raise HTTPException(422, f"options is not JSON: {exc}") from exc
    async with _sem:
        tar_bytes, version, log, status, extra = await asyncio.to_thread(
            _decompile_sync, RUNTIME, file.file, filename, opts
        )
    # fold version+log+status (+ any runtime extra, e.g. java jdeps) into a _meta.json member
    meta = json.dumps({"version": version, "log": log, "status": status, **extra}).encode()
    buf = io.BytesIO(tar_bytes)
    with tarfile.open(fileobj=buf, mode="a") as tar:
        info = tarfile.TarInfo("_meta.json")
        info.size = len(meta)
        tar.addfile(info, io.BytesIO(meta))
    body = buf.getvalue()
    return StreamingResponse(
        io.BytesIO(body),
        media_type="application/x-tar",
        headers={"X-Sidecar-Version": version[:200], "X-Sidecar-Status": status},
    )
