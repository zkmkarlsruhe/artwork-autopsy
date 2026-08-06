#!/usr/bin/env python3
"""PROTOTYPE — "bundle portrait -> max-thinker judgment" for entry-point + work-vs-commodity.

Standalone, NO pipeline integration. Proves the idea: deterministic EXTRACTS a compact portrait of an
unpacked bundle (file-tree histogram + per-executable "jist" via LIEF), the max-thinker JUDGES which
file(s) are the entry point, which are the authored work, which are commodity runtime/helpers/
installers — returning a PROPOSAL with confidence + a need_researcher flag (the "is this right / look
harder" gate) and an entry-point LIST (multi-entry works are native).

Usage:  python proto_entry_judge.py <unpacked-bundle-dir> [--model zkm/ovh-max]
Reads the gateway creds from ../.env (AUTOPSY_LLM__BASE_URL / __API_KEY / __ALIAS_AGENT).
Parse-never-execute: LIEF only reads headers/resources; nothing is run.
"""

from __future__ import annotations

import argparse
import collections
import contextlib
import json
import os
import sys
from pathlib import Path

try:
    import lief  # declared autopsy dependency

    lief.logging.disable()
except ImportError:
    print("need lief (run in the autopsy poetry venv)", file=sys.stderr)
    sys.exit(2)

import httpx  # noqa: TID251 — standalone prototype; the real pipeline phase will use the ai/ LLM seam

_EXE_EXTS = {".exe", ".dll", ".scr", ".cpl", ".ocx"}
_RUNTIME_IMPORT_HINTS = {  # import DLL -> what runtime it implies (the tell-tale)
    "unityplayer.dll": "Unity",
    "mono-2.0-bdwgc.dll": "Mono/Unity",
    "d3d11.dll": "Direct3D",
    "qtmlclient.dll": "QuickTime",
    "sdl.dll": "SDL",
    "sdl2.dll": "SDL2",
    "openal32.dll": "OpenAL",
    "mscoree.dll": ".NET-CLR",
    "python27.dll": "Python2.7",
    "python3.dll": "Python3",
    "iml32.dll": "Director",
    "dirapi.dll": "Director",
}
_VERSION_KEYS = (
    "CompanyName",
    "ProductName",
    "FileDescription",
    "OriginalFilename",
    "LegalCopyright",
)
_AUTHORED_HINTS = ("assembly-csharp", "firstpass")  # Unity's fixed name for compiled user scripts
_DIAGNOSTIC_HINTS = ("player", "crash", "mono-2.0", "launcher", "game")  # not stock lib DLLs
_MAX_EXES = 30  # cap the jist table (after prioritisation)
_MAX_TREE_LINES = 120  # cap the tree skeleton


def _version_raw(data: bytes) -> dict:
    """VERSIONINFO string values by a version-agnostic UTF-16LE scan of the RT_VERSION resource
    (LIEF 1.0 dropped the old version API). Approximate but robust: find the key, read the adjacent
    UTF-16LE value to the next double-null. Parse-never-execute — pure byte reading."""
    out: dict[str, str] = {}
    for key in _VERSION_KEYS:
        kb = key.encode("utf-16-le")
        i = data.find(kb)
        if i < 0:
            continue
        j = i + len(kb)
        while (
            j < len(data) - 2 and data[j : j + 2] == b"\x00\x00"
        ):  # skip null padding to the value
            j += 2
        end = j
        while end < len(data) - 2 and data[end : end + 2] != b"\x00\x00":
            end += 2
        val = data[j:end].decode("utf-16-le", "ignore").strip()
        if val and val.isprintable() and len(val) < 200:
            out[key] = val
    return out


# ---------------------------------------------------------------------------
# Deterministic extraction — the portrait
# ---------------------------------------------------------------------------


def _pe_jist(path: Path, root: Path) -> dict | None:
    """Header + VERSIONINFO + imports for one PE (parse-never-execute). None if not a PE."""
    try:
        data = path.read_bytes()
        if data[:2] != b"MZ":
            return None
        pe = lief.PE.parse(str(path))
    except Exception:
        return None
    if pe is None:
        return None
    oh = getattr(pe, "optional_header", None)
    is_dll = (
        bool(pe.header.has_characteristic(lief.PE.Header.CHARACTERISTICS.DLL))
        if pe.header
        else False
    )
    subsystem = str(oh.subsystem).split(".")[-1] if oh else "?"
    is_dotnet = pe.has_configuration and False  # cheap flag below via data directory
    try:
        is_dotnet = pe.has_import("mscoree.dll") or any(
            d.type == lief.PE.DataDirectory.TYPES.CLR_RUNTIME_HEADER and d.size > 0
            for d in (pe.data_directories or [])
        )
    except Exception:
        is_dotnet = pe.has_import("mscoree.dll") if hasattr(pe, "has_import") else False

    imports = []
    with contextlib.suppress(Exception):
        imports = [i.name.lower() for i in pe.imports]
    runtimes = sorted({_RUNTIME_IMPORT_HINTS[i] for i in imports if i in _RUNTIME_IMPORT_HINTS})

    version = _version_raw(data)

    rel = path.relative_to(root).as_posix()
    data_sibling = (path.parent / f"{path.stem}_Data").is_dir()  # Unity player tell
    installer = any(t in path.name.lower() for t in ("setup", "install", "_installer"))
    return {
        "path": rel,
        "kind": "dll" if is_dll else "exe",
        "arch": ".NET" if is_dotnet else "native",
        "subsystem": subsystem,
        "size_kb": round(path.stat().st_size / 1024),
        "imports_runtime": runtimes,
        "version": version,
        "has_Data_sibling": data_sibling,
        "name_says_installer": installer,
    }


def build_portrait(root: Path) -> dict:
    """Full dir skeleton (histogram per dir) + rich jist for every executable, bulk summarized."""
    dir_hist: dict[str, collections.Counter] = {}
    exe_paths: list[Path] = []
    total_files = 0
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        total_files += 1
        d = p.parent.relative_to(root).as_posix() or "."
        dir_hist.setdefault(d, collections.Counter())[p.suffix.lower() or "<none>"] += 1
        if p.suffix.lower() in _EXE_EXTS:
            exe_paths.append(p)

    # Prioritise so the DIAGNOSTIC binaries survive the cap over a flood of stock lib DLLs: every
    # .exe (0), authored-code DLLs (1, Assembly-CSharp), tell-tale runtime DLLs (2, UnityPlayer/crash),
    # then shallowest of the rest (3). Without this, 148 stock UnityEngine.*.dll would evict the exe
    # + player + crash-handler the judgment actually needs to see.
    def _prio(p: Path) -> tuple[int, int, str]:
        n = p.name.lower()
        if p.suffix.lower() == ".exe":
            s = 0
        elif any(h in n for h in _AUTHORED_HINTS):
            s = 1
        elif any(h in n for h in _DIAGNOSTIC_HINTS):
            s = 2
        else:
            s = 3
        return (s, len(p.relative_to(root).parts), p.as_posix())

    exes: list[dict] = []
    for p in sorted(exe_paths, key=_prio):
        if len(exes) >= _MAX_EXES:
            break
        j = _pe_jist(p, root)
        if j is not None:
            exes.append(j)

    tree_lines = []
    for d in sorted(dir_hist):
        hist = dir_hist[d]
        top = ", ".join(f"{ext}:{n}" for ext, n in hist.most_common(6))
        tree_lines.append(f"{d}/  ({sum(hist.values())} files: {top})")
    return {
        "root": root.name,
        "total_files": total_files,
        "tree": tree_lines[:_MAX_TREE_LINES],
        "executables": exes,
    }


# ---------------------------------------------------------------------------
# Judgment — the max-thinker
# ---------------------------------------------------------------------------

_SYSTEM = """You are a digital-preservation analyst. Given a delivered software/artwork bundle you
CANNOT run, separate the AUTHORED WORK from its COMMODITY execution environment and name the entry
point(s) — the thing(s) a user launches. You see the file tree (per-dir type histogram) and, for
every executable, its metadata (PE header, VERSIONINFO company/product/description, tell-tale runtime
imports, size, whether it has a matching *_Data folder, whether its name says installer).

Reason like a conservator:
- A game-engine build (Unity/Unreal/Godot) bundles the WORK together WITH a commodity runtime: the
  launcher exe (often with a matching *_Data folder) + the authored assembly (e.g. Assembly-CSharp.dll)
  are the WORK; UnityPlayer.dll, the Mono runtime, stock UnityEngine.*/Unity.* DLLs, and
  UnityCrashHandler are COMMODITY.
- A helper (crash handler, updater) self-describes in FileDescription/ProductName — commodity.
- An installer is usually commodity, BUT some works ship AS a self-installing package — then the
  installer IS the work. If unsure, say so.
- Multiple executables may TOGETHER be the work (installed together).

Return STRICT JSON only:
{
  "entry_points": [{"path": str, "role": "primary"|"installed-together"|"helper"|"installer-is-work", "reason": str}],
  "work_members": [str],
  "commodity_members": [str],
  "commodity_summary": str,
  "confidence": "high"|"medium"|"low",
  "need_researcher": bool,
  "question_for_researcher": str,
  "reasoning": str
}
Set need_researcher=true (with a concrete question) whenever the bytes are ambiguous — never guess
destructively."""


def judge(portrait: dict, base_url: str, api_key: str, model: str) -> dict:
    user = "BUNDLE PORTRAIT\n\nTree:\n" + "\n".join(portrait["tree"])
    user += f"\n\nTotal files: {portrait['total_files']}\n\nExecutables ({len(portrait['executables'])}):\n"
    for e in portrait["executables"]:
        user += json.dumps(e, ensure_ascii=False) + "\n"
    user += "\nReturn the JSON verdict."
    payload = {
        "model": model,
        "messages": [{"role": "system", "content": _SYSTEM}, {"role": "user", "content": user}],
        "temperature": 0,
        "max_tokens": 8000,  # ovh-max is a reasoning model — leave headroom or content comes back null
        "response_format": {"type": "json_object"},
    }
    last = ""
    for attempt in range(3):  # reasoning models intermittently return null content / finish=length
        resp = httpx.post(
            base_url.rstrip("/") + "/chat/completions",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json=payload,
            timeout=240,
        )
        resp.raise_for_status()
        choice = resp.json()["choices"][0]
        content = choice["message"].get("content")
        if content:
            return json.loads(content)
        last = (
            f"empty content (finish_reason={choice.get('finish_reason')}) on attempt {attempt + 1}"
        )
    raise RuntimeError(f"model returned no content after 3 tries: {last}")


def _load_env(env_path: Path) -> dict:
    out = {}
    if env_path.is_file():
        for line in env_path.read_text().splitlines():
            if "=" in line and not line.strip().startswith("#"):
                k, _, v = line.partition("=")
                out[k.strip()] = v.strip()
    return {**out, **os.environ}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("bundle_dir")
    ap.add_argument("--model", default=None)
    ap.add_argument("--portrait-only", action="store_true", help="print the portrait, skip the LLM")
    args = ap.parse_args()

    root = Path(args.bundle_dir).resolve()
    if not root.is_dir():
        sys.exit(f"not a dir: {root}")
    env = _load_env(Path(__file__).resolve().parent.parent / ".env")

    portrait = build_portrait(root)
    print("=== PORTRAIT ===")
    print(
        f"root={portrait['root']}  files={portrait['total_files']}  exes={len(portrait['executables'])}"
    )
    for line in portrait["tree"]:
        print("  " + line)
    print("--- executables ---")
    for e in portrait["executables"]:
        print("  " + json.dumps(e, ensure_ascii=False))
    if args.portrait_only:
        return

    model = args.model or env.get("AUTOPSY_LLM__ALIAS_AGENT", "zkm/ovh-max")
    print(f"\n=== JUDGMENT (model={model}) ===")
    verdict = judge(portrait, env["AUTOPSY_LLM__BASE_URL"], env["AUTOPSY_LLM__API_KEY"], model)
    print(json.dumps(verdict, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
