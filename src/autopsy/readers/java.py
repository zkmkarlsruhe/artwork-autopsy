"""The ``JavaDeepReader`` — runtime-routed deep-read for Java/JVM works (analysis-arsenal §2/§6).

This is a Java/QuickTime-for-Java (MRJ) work. The right "decompile" for a ``.jar``/``.class`` is NOT Ghidra (JVM bytecode), it
is the Java toolchain — and the highest-value layer is DETERMINISTIC, no LLM, no execution:

  * **MANIFEST.MF** (pure-Python zip read) → ``Main-Class`` = the deterministic entry point +
    ``Class-Path`` = the declared dependency surface.
  * **.class major version** (pure-Python) → the JRE era (major 45 = JDK 1.0/1.1 applet era … 52 =
    Java 8) — a hard obsolescence fact that pins the period JRE base VM.
  * **jdeps** (JDK built-in, in the side-car) → the static dependency CLOSURE — e.g. the
    QuickTime-for-Java ``quicktime.*`` surface as a hard obsolescence fact → ``imports`` edges.
  * **JADX** (in the side-car) → ``.jar``/``.class`` → clean Java source → URLs / referenced files →
    ``connects`` / ``reads`` edges.

The JVM-heavy half (jdeps + JADX) lives in a deep-read SIDE-CAR (the charter keeps the JVM out of the
slim worker); the reader shells INTO it via ``docker exec`` over the shared workspace. The pure-Python
MANIFEST/era facts always run, so the deterministic entry point + JRE era survive even when the
side-car is absent — then the jdeps/JADX half degrades to a flagged note (the existing contract).

Lives in ``reason/`` (the RE layer) and imports NO ``pydantic_ai`` (charter rule #1).
"""

from __future__ import annotations

import json
import logging
import re
import zipfile
from pathlib import Path

from autopsy.atomicio import write_text_atomic
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.domain.phases.causal import record_decompile_results
from autopsy.readers import net_probe
from autopsy.readers._analysis_root import analysis_root, read_tree_text
from autopsy.readers._sidecar_client import decompile, sidecar_availability

_log = logging.getLogger(__name__)

#: .class major version → JRE/era label (the deterministic obsolescence fact, no JVM needed).
_CLASS_MAJOR_ERA: dict[int, str] = {
    45: "JDK 1.0/1.1 (1996-1998, applet era)",
    46: "Java 1.2 (1998)",
    47: "Java 1.3 (2000)",
    48: "Java 1.4 (2002)",
    49: "Java 5 (2004)",
    50: "Java 6 (2006)",
    51: "Java 7 (2011)",
    52: "Java 8 (2014)",
    53: "Java 9",
    54: "Java 10",
    55: "Java 11",
    56: "Java 12",
    57: "Java 13",
    58: "Java 14",
    59: "Java 15",
    60: "Java 16",
    61: "Java 17",
    62: "Java 18",
    63: "Java 19",
    64: "Java 20",
    65: "Java 21",
    66: "Java 22",
    67: "Java 23",
    68: "Java 24",
    69: "Java 25",
    70: "Java 26",
}

#: The media-art framework table (analysis-arsenal §2/§6): a jdeps package token → the framework it
#: implies + its native/obsolescence facts. ORDER MATTERS — most-specific prefix first, so
#: ``javax.media.j3d`` resolves to Java3D and ``javax.media.opengl`` to JOGL BEFORE the bare
#: ``javax.media`` catch-all (JMF). ``natives`` are the JNI libs the framework ships (→ pins JRE
#: bitness); ``jre_bits`` is the realistic bitness of the period build; ``api_status`` records
#: whether the API survives in a modern JDK (most of these ``javax.media``/``com.sun`` extension APIs
#: were dropped, ``java.applet`` is REMOVED in JDK 26, March 2026).
_FRAMEWORK_TABLE: tuple[tuple[str, dict[str, object]], ...] = (
    (
        "javax.media.j3d",
        {
            "framework": "Java 3D",
            "natives": ["j3dcore-ogl.dll", "libj3dcore-ogl.so", "j3dcore-d3d.dll"],
            "jre_bits": "32",
            "api_status": "javax.media.j3d is an extension API absent from modern JDKs — install the "
            "period Java3D 1.5.x extension jars + native OpenGL/DirectX layer.",
        },
    ),
    (
        "javax.media.opengl",
        {
            "framework": "JOGL (JSR-231, javax.media.opengl)",
            "natives": ["jogl.dll", "gluegen-rt.dll", "libjogl.so", "libgluegen-rt.so"],
            "jre_bits": "32",
            "api_status": "old JSR-231 javax.media.opengl namespace (pre-JOGL2) — needs the matching "
            "native jogl/gluegen jars on java.library.path.",
        },
    ),
    (
        # MUST precede the bare ``javax.media.jai`` below — first-prefix-wins, and the JNI codec
        # namespace is MORE specific (``javax.media.jai.jni.*`` must not resolve to plain JAI).
        "javax.media.jai.jni",
        {
            "framework": "JAI (native codec)",
            "natives": ["clib_jiio.dll", "libclib_jiio.so"],
            "jre_bits": "32",
            "api_status": "JAI Image-I/O native codec — 32-bit; extension API gone from modern JDKs.",
        },
    ),
    (
        "javax.media.jai",
        {
            "framework": "JAI (Java Advanced Imaging)",
            "natives": ["mlib_jai.dll", "libmlib_jai.so", "mlib_jai_mmx.dll"],
            "jre_bits": "32",
            "api_status": "javax.media.jai extension API gone from modern JDKs; the medialib native "
            "accelerator is 32-bit — a pure-Java fallback exists but is slower.",
        },
    ),
    (
        "com.jogamp",
        {
            "framework": "JOGL 2 (com.jogamp)",
            "natives": ["libjogl_desktop.so", "libgluegen_rt.so", "jogl_desktop.dll"],
            "jre_bits": "match",
            "api_status": "JOGL2 — bundle the platform-matching gluegen/jogl native jars.",
        },
    ),
    (
        "javax.media",
        {
            "framework": "JMF (Java Media Framework)",
            "natives": ["jmutil.dll", "jmam.dll", "jmdaud.dll", "jmnativ.dll", "libjmutil.so"],
            "jre_bits": "32",
            "api_status": "javax.media (JMF) is a dead extension API — the performance-pack codecs "
            "are 32-bit native; the cross-platform pure-Java build decodes few formats.",
        },
    ),
    (
        "org.lwjgl",
        {
            "framework": "LWJGL",
            "natives": ["lwjgl.dll", "liblwjgl.so", "OpenAL32.dll", "libopenal.so"],
            "jre_bits": "32",
            "api_status": "LWJGL 2.x natives are 32-bit-era; must sit on java.library.path — bitness "
            "must match the JRE.",
        },
    ),
    (
        "processing.core",
        {
            "framework": "Processing",
            "natives": ["jogl.dll", "gluegen-rt.dll", "libjogl.so"],
            "jre_bits": "32",
            "api_status": "Processing 1.x/2.x sketch — the P3D/OPENGL renderers pull in (32-bit-era) "
            "JOGL natives; pin the period Processing core.jar + JRE.",
        },
    ),
    (
        "org.python",
        {
            "framework": "Jython",
            "natives": [],
            "jre_bits": "any",
            "api_status": "Jython (Python-on-JVM) — pure Java, no native; pin the Jython jar version "
            "+ its Python stdlib. Modern JDK ok if the Jython build supports it.",
        },
    ),
    (
        "quicktime",
        {
            "framework": "QuickTime for Java (QTJava)",
            "natives": ["QTJava.dll", "QTJavaNative.dll", "libQTJNative.jnilib"],
            "jre_bits": "32",
            "api_status": "quicktime.* (QTJava) needs the native QuickTime runtime (Win/Mac only, "
            "32-bit); QuickTime-for-Windows was discontinued 2016 and QTJava is dead — pin a period "
            "OS+QuickTime VM.",
        },
    ),
    (
        "java.applet",
        {
            "framework": "Applet",
            "natives": [],
            "jre_bits": "any",
            "api_status": "java.applet is REMOVED in JDK 26 (March 2026) — no current JRE runs "
            "applets; use CheerpJ (applet→WASM) or a period browser + Java plug-in in a VM.",
        },
    ),
    (
        "javax.swing",
        {
            "framework": "Swing/AWT GUI",
            "natives": [],
            "jre_bits": "any",
            "api_status": "Swing/AWT — look-and-feel + font metrics drift across JREs; where the GUI "
            "is the work, pin the period JRE.",
        },
    ),
)


def _match_framework(token: str) -> dict[str, object] | None:
    """First media-art framework whose package prefix ``token`` falls under (most-specific first)."""
    for prefix, spec in _FRAMEWORK_TABLE:
        if token == prefix or token.startswith(prefix + "."):
            return spec
    return None


def _framework_findings(target: str, tokens: set[str]) -> list[Finding]:
    """Map jdeps package tokens → per-framework dependency Findings + native-dep notes.

    Each detected framework emits a ``dependency`` Finding (feeds the guest dep graph) plus a
    ``native-dependency`` note carrying the JRE-bitness pin + the API-obsolescence fact.
    """
    matched: dict[str, dict[str, object]] = {}  # framework name → its spec
    packages_by_fw: dict[str, list[str]] = {}  # framework name → example package tokens
    for tok in sorted(tokens):
        spec = _match_framework(tok)
        if spec is None:
            continue
        fname = str(spec["framework"])
        matched.setdefault(fname, spec)
        pkgs = packages_by_fw.setdefault(fname, [])
        if len(pkgs) < 8:
            pkgs.append(tok)
    name = Path(target).name
    out: list[Finding] = []
    for fname, spec in matched.items():
        packages = packages_by_fw.get(fname, [])
        natives = spec.get("natives") or []
        jre_bits = str(spec.get("jre_bits", "any"))
        out.append(
            Finding(
                kind="dependency",
                layer=Layer.GUEST,
                summary=f"{name}: uses {fname} (media-art framework)",
                detail={
                    "from": name,
                    "framework": fname,
                    "needs": [fname],
                    "packages": packages,
                    "native_libs": natives,
                    "jre_bits": jre_bits,
                    "format": "jar",
                    "via": "jdeps-framework",
                },
                evidence=f"jdeps package closure → {', '.join(packages[:3])}",
                source_tool="java-deep-read (framework-table)",
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
        pin = (
            "pin a 32-bit JRE (native libs are 32-bit only)"
            if jre_bits == "32"
            else "match JRE bitness to the framework's native libs"
            if jre_bits == "match"
            else "no native bitness constraint"
        )
        out.append(
            Finding(
                kind="native-dependency",
                layer=Layer.HOST if natives else Layer.GUEST,
                summary=f"{name}: {fname} → {pin}",
                detail={
                    "from": name,
                    "framework": fname,
                    "native_libs": natives,
                    "jre_bitness_pin": pin,
                    "api_status": spec.get("api_status", ""),
                    "via": "framework-native-note",
                },
                evidence=str(spec.get("api_status", f"{fname} native/obsolescence note")),
                source_tool="java-deep-read (framework-table)",
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    return out


#: Side-car run budget (jdeps/JADX over a small art jar are fast; cap so a hang degrades).
_SIDECAR_TIMEOUT_S = 180.0
#: Decompiler chain jar/binary locations inside the Java deep-read side-car (see the Dockerfile).
#: Cap on JADX-decompiled source bytes scanned for URLs/refs (recon, not exhaustive).
_JADX_SCAN_CAP = 8 * 1024 * 1024
#: Bounded budget for the pure-Python .class/jar constant-pool net-primitive string scan.
_CLASS_STRINGS_CAP = 4 * 1024 * 1024
_CLASS_ENTRY_CAP = 8 * 1024 * 1024  # skip a single (possibly zip-bomb) .class larger than this
#: Cap on the MANIFEST.MF inflate. A real manifest is a few KB of text; a jar is free to DECLARE a
#: gigabyte one that compresses to nothing, and jars are deliberately exempt from the nested-archive
#: guard, so this is the only thing standing between a hostile jar and the runner's memory. Read the
#: prefix through ``ZipFile.open`` (streamed, stops at the cap) rather than ``ZipFile.read`` (which
#: inflates the whole member first, then slices — too late).
_MANIFEST_CAP = 1024 * 1024  # 1 MiB
#: Bytes of a ``.class`` needed for the era probe: CAFEBABE + minor + major.
_CLASS_HEAD_BYTES = 8
_CLASS_ENTRIES_CAP = 2000
_PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{4,}")

_URL_RE = re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s\"'<>)\]]+", re.IGNORECASE)
_FILE_RE = re.compile(r"\b[\w\-/]+\.[A-Za-z0-9]{2,5}\b")
#: Resource extensions worth surfacing as ``reads`` edges from decompiled source (art assets/config).
_REF_EXTS = (
    ".txt",
    ".cfg",
    ".ini",
    ".dat",
    ".properties",
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".mov",
    ".mp4",
    ".wav",
    ".mp3",
    ".aif",
    ".aiff",
    ".jar",
    ".class",
    ".afg",
)


class JavaDeepReader:
    """Deep-read a Java ``.jar``/``.class`` → Findings (MANIFEST + .class-era + jdeps + JADX).

    The MANIFEST + .class-era facts are pure-Python and ALWAYS produced. ``jdeps``/``JADX`` run in
    the configured side-car container via ``docker exec``; when that container is unset/absent the
    reader still returns the deterministic facts and flags the missing deep half — it NEVER raises
    into the deterministic pipeline (charter guard).
    """

    def __init__(self, url: str | None) -> None:
        self._url = url

    @property
    def available(self) -> bool:
        """Whether the JVM side-car URL (jdeps + decompiler chain) is configured.

        The MANIFEST/era half runs regardless; ``available`` reflects the DEEP half so the pipeline's
        "via side-car vs flagged-note" accounting is honest.
        """
        return bool(self._url)

    @property
    def availability(self) -> tuple[bool, str]:
        """``(available?, reason)`` for the JVM side-car (the router's per-runtime map)."""
        return sidecar_availability(self._url)

    async def deep_read_binary(self, target: str, kb: IntakeReport) -> list[Finding]:
        """Deep-read ``target``. Degrades the side-car half to a flagged note; never crashes.

        Always: MANIFEST/era facts + a persisted ``analysis/java/<artifact>/java-report.json``.
        With a side-car: jdeps closure + the CFR→Vineflower→Procyon→jadx→Krakatau decompiler chain,
        whose source trees are PERSISTED under the drive's ``analysis/java/<artifact>/`` (not /tmp).
        """
        avail, why = self.availability
        _log.info(
            "java deep-read on %s (side-car %s: %s)",
            Path(target).name,
            "available" if avail else "unavailable",
            why,
        )
        findings: list[Finding] = []
        try:
            findings += _manifest_and_era_findings(target)
        except Exception as exc:  # a corrupt jar must not crash the loop
            _log.warning("java MANIFEST/class read failed for %s: %s", Path(target).name, exc)
            findings.append(_flag(target, f"MANIFEST/class read failed: {exc}", "java-deep-read"))
        # Pure-Python net-operation hunt over the .class/jar constant-pool strings (no JVM needed):
        # a network-active jar surfaces its net primitives even when the side-car decompile is absent.
        try:
            findings += _class_strings_net_findings(target)
        except Exception as exc:  # a hostile jar must not crash the loop
            _log.warning("java class-strings net scan failed for %s: %s", Path(target).name, exc)
            findings.append(
                _flag(target, f"class-strings net scan failed: {exc}", "java-deep-read")
            )
        if self.available:
            try:
                findings += await self._sidecar_findings(target, kb)
            except Exception as exc:  # side-car unreachable / docker error — DEGRADE, never crash
                _log.warning("java side-car unreachable for %s: %s", Path(target).name, exc)
                findings.append(_flag(target, f"side-car unreachable: {exc}", "java-deep-read"))
        else:
            _log.warning(
                "java side-car absent for %s — jdeps + decompiler chain deferred (%s)",
                Path(target).name,
                why,
            )
            findings.append(
                _flag(
                    target,
                    "jdeps + decompiler chain (CFR/Vineflower/Procyon/jadx/Krakatau) deferred — no "
                    "Java deep-read side-car (set sidecars.java_deep_read_url)",
                    "java-deep-read",
                )
            )
        # The java-report.json + required-JRE verdict + run-recipe hints are DETERMINISTIC — write
        # them whether or not the side-car ran (they degrade to what the pure-Python half found).
        try:
            findings.append(_write_report(target, kb, findings))
        except Exception as exc:  # a report-write failure must not crash the loop either
            _log.warning("java-report write failed for %s: %s", Path(target).name, exc)
            findings.append(_flag(target, f"java-report write failed: {exc}", "java-deep-read"))
        record_decompile_results(kb, findings)
        _log.info("java deep-read on %s produced %d finding(s)", Path(target).name, len(findings))
        return findings

    async def _sidecar_findings(self, target: str, kb: IntakeReport) -> list[Finding]:
        """POST the jar to the side-car → the WHOLE jdeps + decompiler chain runs there (upload once)
        → the client extracts the persisted trees and harvests them HOST-side. No docker exec, no
        shared mount; the branch decisions (obfuscated → jadx/Krakatau, cfr-empty → Krakatau) run
        server-side and the jdeps stdout rides back in ``res.meta``."""
        assert self._url is not None
        root = _analysis_src_root(target)
        obfuscated = _is_obfuscated(kb, target)
        res = await decompile(
            self._url,
            target,
            "java",
            outdir=root,
            timeout=_SIDECAR_TIMEOUT_S + 60.0,
            options={"obfuscated": obfuscated},
        )
        out: list[Finding] = []
        jdeps_text = str(res.meta.get("jdeps", ""))
        if jdeps_text.strip():
            out += _jdeps_to_findings(target, jdeps_text)
        out += _harvest_java_chain(target, root, obfuscated)
        out += _authored_findings(target, res.meta, "java-deep-read")
        return out


# ---------------------------------------------------------------------------
# Pure-Python half — MANIFEST.MF + .class era (no JVM, always runs)
# ---------------------------------------------------------------------------


def _parse_manifest(text: str) -> dict[str, str]:
    """Parse MANIFEST.MF main attributes (handle 72-col continuation lines)."""
    attrs: dict[str, str] = {}
    key = ""
    for raw in text.splitlines():
        if raw.startswith(" ") and key:  # continuation
            attrs[key] += raw[1:]
            continue
        if ":" in raw:
            key, _, val = raw.partition(":")
            key = key.strip()
            attrs[key] = val.strip()
        if raw.strip() == "":  # blank line ends the main section
            break
    return attrs


def _manifest_and_era_findings(target: str) -> list[Finding]:
    """MANIFEST Main-Class/Class-Path + the .class major-version JRE era (pure Python)."""
    name = Path(target).name
    findings: list[Finding] = []
    if not zipfile.is_zipfile(target):
        # A bare .class on disk — still read its era.
        era = _class_era_from_path(target)
        if era is not None:
            findings.append(_era_finding(target, era, name))
        return findings

    with zipfile.ZipFile(target) as zf:
        names = zf.namelist()
        # -- MANIFEST.MF --
        main_class: str | None = None
        if "META-INF/MANIFEST.MF" in names:
            with zf.open("META-INF/MANIFEST.MF") as fh:
                raw = fh.read(_MANIFEST_CAP)
            attrs = _parse_manifest(raw.decode("utf-8", "replace"))
            main_class = attrs.get("Main-Class") or None
            class_path = attrs.get("Class-Path") or ""
            if main_class:
                findings.append(_entry_finding(target, main_class, name))
            cp = [c for c in class_path.split() if c]
            if cp:
                findings.append(
                    Finding(
                        kind="dependency",
                        layer=Layer.GUEST,
                        summary=f"{name}: MANIFEST Class-Path ({len(cp)} entr(ies))",
                        detail={
                            "from": name,
                            "needs": sorted(cp),
                            "format": "jar",
                            "via": "manifest",
                        },
                        evidence="MANIFEST.MF Class-Path",
                        source_tool="java-deep-read (MANIFEST)",
                        confidence=Confidence.HIGH,
                        target_path=target,
                    )
                )
        # -- .class era (read the first class's major version) --
        era = _class_era_from_zip(zf, names)
        if era is not None:
            findings.append(_era_finding(target, era, name))
        # -- the contained top-level classes (the entry candidates when MANIFEST has no Main-Class) --
        classes = sorted(
            n[:-6].replace("/", ".") for n in names if n.endswith(".class") and "$" not in n
        )
        if classes and main_class is None:
            findings.append(
                Finding(
                    kind="file-reference",
                    layer=Layer.GUEST,
                    summary=f"{name}: {len(classes)} top-level class(es), no Main-Class in MANIFEST",
                    detail={
                        "from": name,
                        "classes": classes[:50],
                        "note": "entry point not declared in MANIFEST — launched via `java -cp` "
                        "(see a .bat/.sh launcher); candidate main classes listed",
                        "via": "jar-index",
                    },
                    evidence="jar class index (no Main-Class)",
                    source_tool="java-deep-read (jar-index)",
                    confidence=Confidence.MEDIUM,
                    target_path=target,
                )
            )
    return findings


def _entry_finding(target: str, main_class: str, name: str) -> Finding:
    return Finding(
        kind="entry-point",
        layer=Layer.GUEST,
        summary=f"{name}: Main-Class {main_class} (deterministic entry point)",
        detail={
            "from": name,
            "main_class": main_class,
            "kind": "jar",
            "via": "manifest",
        },
        evidence="MANIFEST.MF Main-Class",
        source_tool="java-deep-read (MANIFEST)",
        confidence=Confidence.HIGH,
        target_path=target,
    )


def _era_finding(target: str, era: str, name: str) -> Finding:
    return Finding(
        kind="toolchain",
        layer=Layer.GUEST,
        summary=f"{name}: compiled for {era}",
        detail={"from": name, "format": "jvm-bytecode", "jre_era": era, "via": "class-major"},
        evidence="JVM .class major version",
        source_tool="java-deep-read (class-major)",
        confidence=Confidence.HIGH,
        target_path=target,
    )


def _class_era_from_zip(zf: zipfile.ZipFile, names: list[str]) -> str | None:
    for n in names:
        if n.endswith(".class"):
            # Stream the 8-byte header out; ``zf.read(n)`` would inflate the entire class first.
            with zf.open(n) as fh:
                head = fh.read(_CLASS_HEAD_BYTES)
            return _class_era(head)
    return None


def _class_era_from_path(path: str) -> str | None:
    try:
        with open(path, "rb") as fh:
            return _class_era(fh.read(8))
    except OSError:
        return None


def _class_era(head: bytes) -> str | None:
    """Map a ``.class`` file's 8-byte head (CAFEBABE + minor + major) to a JRE-era label."""
    if len(head) < 8 or head[:4] != b"\xca\xfe\xba\xbe":
        return None
    major = int.from_bytes(head[6:8], "big")
    return _CLASS_MAJOR_ERA.get(major, f"JVM major {major}")


# ---------------------------------------------------------------------------
# Side-car half — jdeps + JADX output parsing
# ---------------------------------------------------------------------------


def _jdeps_to_findings(target: str, text: str) -> list[Finding]:
    """``jdeps -verbose:class`` output → a dependency-closure Finding (feeds ``imports`` edges).

    jdeps prints ``<from> -> <to> <module/jar>`` arrows; we collect the distinct external PACKAGE
    roots the jar depends on (``quicktime.*``, ``javax.media.*``, ``java.applet`` …) — the
    QuickTime-for-Java / applet surfaces are exactly the hard obsolescence facts we want.
    """
    deps: set[str] = set()
    tokens: set[str] = set()  # full dotted package/type tokens — fed to the framework table
    for line in text.splitlines():
        if "->" not in line:
            continue
        rhs = line.split("->", 1)[1].strip()
        token = rhs.split()[0] if rhs else ""
        if not token or token.startswith("java.lang"):
            continue
        tokens.add(token)
        # Keep the top two package segments as the dependency root (quicktime.std.movies -> quicktime).
        root = ".".join(token.split(".")[:2]) if "." in token else token
        if root and not root.startswith(("not", "found")):
            deps.add(root)
    findings: list[Finding] = []
    if deps:
        needs = sorted(deps)
        # QTJava is ``quicktime.*`` ONLY — the old ``"media" in d`` substring wrongly flagged any
        # ``javax.media.*`` (JMF/JOGL/JAI) dep as QuickTime-for-Java.
        quicktime = any(d.startswith("quicktime") for d in needs)
        findings.append(
            Finding(
                kind="dependency",
                layer=Layer.GUEST,
                summary=f"{Path(target).name}: jdeps closure ({len(needs)} package root(s))"
                + (" incl. QuickTime-for-Java" if quicktime else ""),
                detail={
                    "from": Path(target).name,
                    "needs": needs,
                    "format": "jar",
                    "via": "jdeps",
                    "quicktime_for_java": quicktime,
                },
                evidence="jdeps -verbose:class",
                source_tool="java-deep-read (jdeps)",
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    # Media-art framework table: Java3D / JMF / JOGL / LWJGL / JAI / Processing / Jython / Applet /
    # Swing / QTJava — each a dependency Finding + a native-dep / API-obsolescence note.
    findings += _framework_findings(target, tokens)
    return findings


def _jadx_source_to_findings(target: str, src: str) -> list[Finding]:
    """JADX-decompiled Java source → endpoint (URL) + referenced-file Findings."""
    if not src:
        return []
    name = Path(target).name
    urls = sorted({u for u in _URL_RE.findall(src) if len(u) > len("http://")})
    refs = sorted(
        {
            m
            for m in _FILE_RE.findall(src)
            if Path(m).suffix.lower() in _REF_EXTS and Path(m).name.lower() != name.lower()
        }
    )
    findings: list[Finding] = []
    for url in urls:
        findings.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=f"endpoint in {name} (JADX): {url}",
                detail={
                    "url": url,
                    "status": "likely-dead",
                    "handling": "proxy/serve-from-archive",
                },
                evidence="JADX decompiled source",
                source_tool="java-deep-read (JADX)",
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    if refs:
        findings.append(
            Finding(
                kind="file-reference",
                layer=Layer.GUEST,
                summary=f"{name} references {len(refs)} resource(s) (JADX)",
                detail={"from": name, "references": refs, "via": "jadx"},
                evidence="JADX decompiled source",
                source_tool="java-deep-read (JADX)",
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Shared net-operation hunt (net_probe) — decompiled source + .class/jar strings
# ---------------------------------------------------------------------------


def _net_probe_findings(target: str, text: str, *, via: str, evidence: str) -> list[Finding]:
    """Neutral ``net_call_blocks`` finding from the shared net_probe hunt (runtime ``java``).

    Generic net-operation primitives only (no URL/host regex): the surrounding Java is lifted per
    call site for the LLM, which extracts the endpoints itself. Never raises — degrades to nothing.
    """
    try:
        blocks = net_probe.find_net_call_blocks(text, "java")
    except Exception as exc:
        _log.warning("java net_probe hunt (%s) failed for %s: %s", via, Path(target).name, exc)
        return []
    if not blocks:
        return []
    name = Path(target).name
    return [
        Finding(
            kind="dependency",
            layer=Layer.NETWORK,
            summary=(
                f"{name}: network-active Java — {len(blocks)} net-operation site(s) "
                f"(endpoints need LLM interpretation)"
            ),
            detail={
                "signal": "capability",
                "identified": "Java net access (java.net / HttpClient / socket / OkHttp)",
                "reaches_network": True,
                "via": via,
                "net_call_blocks": blocks,
                "needs_llm_opinion": True,
            },
            evidence=evidence,
            source_tool="java-deep-read (net_probe)",
            confidence=Confidence.MEDIUM,
            target_path=target,
        )
    ]


def _read_class_bytes(target: str) -> bytes:
    """Concatenate (decompressed) ``.class`` bytes from a jar, or the bare ``.class`` — bounded.

    Skips oversized single entries (zip-bomb guard) and caps the total budget; never raises.
    """
    if zipfile.is_zipfile(target):
        chunks: list[bytes] = []
        total = 0
        with zipfile.ZipFile(target) as zf:
            for i, info in enumerate(zf.infolist()):
                if i >= _CLASS_ENTRIES_CAP or total >= _CLASS_STRINGS_CAP:
                    break
                if not info.filename.endswith(".class") or info.file_size > _CLASS_ENTRY_CAP:
                    continue
                try:
                    data = zf.read(info)
                except (KeyError, zipfile.BadZipFile, OSError) as exc:
                    _log.debug("java class-strings: skipped entry %s (%s)", info.filename, exc)
                    continue
                chunks.append(data[: _CLASS_STRINGS_CAP - total])
                total += len(data)
        return b"".join(chunks)
    try:
        with open(target, "rb") as fh:
            return fh.read(_CLASS_STRINGS_CAP)
    except OSError as exc:
        _log.warning("java class-strings: could not read %s: %s", Path(target).name, exc)
        return b""


def _class_strings_net_findings(target: str) -> list[Finding]:
    """Hunt net primitives in the ``.class``/jar constant-pool strings (pure Python, no JVM)."""
    blob = _read_class_bytes(target)
    if not blob:
        return []
    text = "\n".join(m.group().decode("latin-1", "replace") for m in _PRINTABLE_RUN.finditer(blob))
    return _net_probe_findings(
        target, text, via="class-strings", evidence="net_probe hunt (java) over .class/jar strings"
    )


# ---------------------------------------------------------------------------
# Decompiler-chain persistence + the java-report.json deliverable
# ---------------------------------------------------------------------------


def _analysis_src_root(target: str) -> Path:
    """Map a workspace ``target`` → the drive's ``analysis/java/<artifact>/`` persistence dir.

    Delegates to the shared :func:`autopsy.readers._analysis_root.analysis_root` mapping (drive
    layout + collision-free key) with the ``java`` runtime segment.
    """
    return analysis_root(target, "java")


def _harvest_java_chain(target: str, root: Path, obfuscated: bool) -> list[Finding]:
    """Host-side harvest of the decompiler-chain trees the side-car extracted under ``root`` — the
    per-tool source counts + the CFR source scan (URLs/refs/net-probe) + the Krakatau disasm. Reuses
    ``read_tree_text`` (like the flash/dotnet readers), so counting/cat is plain pathlib — the
    in-container ``find``/``cat`` (``docker exec``) is gone. A tool the server didn't run leaves no
    subdir → no finding for it; CFR (the primary) is always reported even at zero."""
    out: list[Finding] = []
    src = root / "src"
    cfr_src, cfr_n = read_tree_text(src, ("*.java",), _JADX_SCAN_CAP)
    out.append(_decompile_finding(target, "CFR", str(src), cfr_n))
    # Behaviours + causal endpoints are lifted centrally by ``_causal_phase`` over the persisted
    # trees; here we keep the CFR URL/ref scan + the net-operation hunt (the connects/reads edges).
    out += _jadx_source_to_findings(target, cfr_src)
    out += _net_probe_findings(
        target, cfr_src, via="cfr-source", evidence="net_probe hunt (java) over CFR source"
    )
    for tool, sub in (("Vineflower", "src-vineflower"), ("Procyon", "src-procyon")):
        d = root / sub
        if d.exists():
            _txt, n = read_tree_text(d, ("*.java",), _JADX_SCAN_CAP)
            out.append(_decompile_finding(target, tool, str(d), n))
    jadx_dir = root / "src-jadx"
    if jadx_dir.exists():
        jadx_src, jadx_n = read_tree_text(jadx_dir, ("*.java",), _JADX_SCAN_CAP)
        out.append(_decompile_finding(target, "jadx", str(jadx_dir), jadx_n))
        out += _jadx_source_to_findings(target, jadx_src)
    disasm = root / "disasm"
    if disasm.exists():
        # Krakatau writes ``.j`` (JVM bytecode assembly). It is registered as a decompile result and
        # then skipped by the causal pass's suffix filter — DELIBERATELY: there is no ``.j`` grammar,
        # so codesem could only regex it, and the same classes are already covered by the JADX
        # ``.java`` tree above. The disassembly earns its place for the OBFUSCATED case, where JADX
        # fails and the bytecode is the only reading left; it stays a human/agent artefact rather
        # than causal-pass input. Stated here because "written, registered, then dropped" otherwise
        # looks exactly like the accident it is not.
        _dtxt, dn = read_tree_text(disasm, ("*.j",), _JADX_SCAN_CAP)
        out.append(_disasm_finding(target, str(disasm), dn, obfuscated))
    return out


def _decompile_finding(target: str, tool: str, outdir: str, java_files: int) -> Finding:
    ok = java_files > 0
    return Finding(
        kind="decompile",
        layer=Layer.GUEST,
        summary=f"{Path(target).name}: {tool} → {java_files} .java file(s) in {Path(outdir).name}/",
        detail={
            "from": Path(target).name,
            "tool": tool,
            "outdir": outdir,
            "java_files": java_files,
            "status": "ok" if ok else "empty",
            "via": "decompiler-chain",
        },
        evidence=f"{tool} decompile persisted to {outdir}",
        source_tool=f"java-deep-read ({tool})",
        confidence=Confidence.HIGH if ok else Confidence.LOW,
        target_path=target,
    )


def _disasm_finding(target: str, outdir: str, files: int, obfuscated: bool) -> Finding:
    reason = (
        "obfuscated → decompile unreliable" if obfuscated else "source decompile produced nothing"
    )
    return Finding(
        kind="disasm",
        layer=Layer.GUEST,
        summary=f"{Path(target).name}: Krakatau disasm → {files} .j file(s) ({reason})",
        detail={
            "from": Path(target).name,
            "tool": "Krakatau",
            "outdir": outdir,
            "disasm_files": files,
            "reason": reason,
            "via": "decompiler-chain-lastresort",
        },
        evidence=f"Krakatau bytecode disassembly persisted to {outdir}",
        source_tool="java-deep-read (Krakatau)",
        confidence=Confidence.MEDIUM,
        target_path=target,
    )


def _is_obfuscated(kb: IntakeReport, target: str) -> bool:
    """Whether a prior ``java_fingerprint`` obfuscation Finding flagged THIS artifact obfuscated."""
    name = Path(target).name.lower()
    for f in kb.findings:
        if f.kind != "obfuscation":
            continue
        tp = (f.target_path or "").lower()
        if (tp.endswith(name) or Path(tp).name == name) and bool(f.detail.get("obfuscated")):
            return True
    return False


def _findings_for(all_findings: list[Finding], target: str) -> list[Finding]:
    """Findings (this run + prior KB) scoped to ``target`` — matched by path/basename."""
    name = Path(target).name.lower()
    out: list[Finding] = []
    for f in all_findings:
        tp = (f.target_path or "").lower()
        if tp and (tp.endswith(name) or Path(tp).name == name):
            out.append(f)
    return out


def _required_jre_verdict(sections: dict[str, object], scoped: list[Finding]) -> str:
    """Compose the required-JRE verdict from class band + native bitness + applet/web-start facts."""
    parts: list[str] = []
    cls = sections.get("class_version")
    if isinstance(cls, dict) and cls.get("jdk_max"):
        parts.append(f"JDK: bytecode targets {cls.get('jdk_max')}")
    # 32-bit pin from any native-dependency note.
    bitness = "unconstrained"
    for f in scoped:
        if f.kind == "native-dependency":
            pin = str(f.detail.get("jre_bitness_pin", ""))
            if "32-bit" in pin:
                bitness = "32-bit JRE required (native lib is 32-bit)"
                break
            if "match" in pin.lower():
                bitness = "match JRE bitness to native libs"
    parts.append(f"bitness: {bitness}")
    verdict = sections.get("entry_point_verdict")
    ev = verdict.get("verdict") if isinstance(verdict, dict) else None
    if ev in ("applet", "web-start", "web-start-applet", "web-start-application"):
        parts.append(
            "applet/Web-Start: java.applet is REMOVED in JDK 26 — pin a period JRE (≤ JDK 25) or "
            "use CheerpJ (no plug-in)"
        )
    return "; ".join(parts)


def _run_recipe_hints(sections: dict[str, object], scoped: list[Finding]) -> list[str]:
    """Run-recipe hints from the entry-point verdict + framework native needs."""
    hints: list[str] = []
    verdict = sections.get("entry_point_verdict")
    if isinstance(verdict, dict) and verdict.get("run_recipe_hint"):
        hints.append(str(verdict["run_recipe_hint"]))
    for f in scoped:
        # Framework native-dep notes carry lib NAMES (list[str]); the JNI inventory carries dicts —
        # only the named-lib case makes a useful java.library.path hint.
        if f.kind != "native-dependency":
            continue
        libs = f.detail.get("native_libs")
        fw = f.detail.get("framework")
        if fw and isinstance(libs, list) and libs and all(isinstance(x, str) for x in libs):
            hints.append(
                f"place {fw} native libs on java.library.path: {', '.join(str(x) for x in libs)}"
            )
    return hints


def _assemble_report(target: str, all_findings: list[Finding]) -> dict[str, object]:
    """Assemble the java-report.json body from every Finding scoped to ``target`` (deterministic)."""
    scoped = _findings_for(all_findings, target)
    sections: dict[str, object] = {}
    manifest: dict[str, object] = {}
    frameworks: list[dict[str, object]] = []
    native_inventory: list[dict[str, object]] = []
    jdeps_closure: list[str] = []
    dead_endpoints: list[str] = []
    decompilers: list[dict[str, object]] = []

    for f in scoped:
        d = f.detail
        via = d.get("via")
        man = d.get("manifest")
        if f.kind == "metadata" and isinstance(man, dict):
            manifest.update(man)
        elif f.kind == "entry-point" and d.get("main_class"):
            manifest.setdefault("Main-Class", d["main_class"])
        elif f.kind in ("entry-verdict",):
            sections["entry_point_verdict"] = d
        elif f.kind == "toolchain" and via == "class-version":
            sections["class_version"] = d
        elif f.kind == "toolchain" and via == "class-major":
            sections.setdefault("class_version", {"jdk_max": d.get("jre_era")})
        elif f.kind == "signing":
            sections["signing"] = d
        elif f.kind == "obfuscation":
            sections["obfuscation"] = d
        elif f.kind == "native-dependency" and via == "jni-native-header":
            libs = d.get("native_libs")
            if isinstance(libs, list):
                native_inventory.extend(libs)
        elif f.kind == "dependency" and via == "jdeps":
            needs = d.get("needs")
            if isinstance(needs, list):
                jdeps_closure = needs  # type: ignore[assignment]
        elif f.kind == "dependency" and via == "jdeps-framework":
            frameworks.append(
                {
                    "framework": d.get("framework"),
                    "packages": d.get("packages"),
                    "native_libs": d.get("native_libs"),
                    "jre_bits": d.get("jre_bits"),
                }
            )
        elif f.kind == "dead-link" and d.get("url"):
            dead_endpoints.append(str(d["url"]))
        elif f.kind in ("decompile", "disasm"):
            decompilers.append(
                {"tool": d.get("tool"), "outdir": d.get("outdir"), "status": d.get("status")}
            )

    sections["manifest"] = manifest
    sections["signing"] = sections.get("signing", {"signed": False})
    sections["obfuscation"] = sections.get("obfuscation", {"obfuscated": False})
    sections["native_lib_inventory"] = native_inventory
    sections["jdeps_closure"] = sorted(set(jdeps_closure))
    sections["frameworks"] = frameworks
    sections["dead_endpoints"] = sorted(set(dead_endpoints))
    sections["decompilers"] = decompilers
    sections["required_jre_verdict"] = _required_jre_verdict(sections, scoped)
    sections["run_recipe_hints"] = _run_recipe_hints(sections, scoped)
    return sections


def _write_report(target: str, kb: IntakeReport, this_run: list[Finding]) -> Finding:
    """Write ``analysis/java/<artifact>/java-report.json`` (atomic); return a pointer Finding.

    Assembles from BOTH prior KB findings (``java_fingerprint``, ``runtime-dispatch``) and this run's
    findings (jdeps, frameworks, decompilers), so the report is complete even when the side-car is
    absent (it degrades to the pure-Python facts).
    """
    root = _analysis_src_root(target)
    report = _assemble_report(target, list(kb.findings) + this_run)
    report_path = root / "java-report.json"
    write_text_atomic(report_path, json.dumps(report, indent=2, sort_keys=True, default=str))
    return Finding(
        kind="artifact",
        layer=Layer.GUEST,
        summary=f"{Path(target).name}: java-report.json written",
        detail={
            "from": Path(target).name,
            "report_path": str(report_path),
            "required_jre_verdict": report.get("required_jre_verdict"),
            "run_recipe_hints": report.get("run_recipe_hints"),
            "via": "java-report",
        },
        evidence=f"java-report.json persisted to {report_path}",
        source_tool="java-deep-read (report)",
        confidence=Confidence.HIGH,
        target_path=target,
    )


def _authored_findings(target: str, meta: dict, source_tool: str) -> list[Finding]:
    """Fold the side-car's ``authored`` format-metadata (UTF-8 already) into ``artist-note`` Findings —
    a verbatim map, no per-format logic (the extraction lives in the side-car). Rendered by the
    report's artist-hand section + the behaviour-map annotation lift."""
    out: list[Finding] = []
    for item in meta.get("authored") or []:
        text = str(item.get("text", "")).strip()
        if not text:
            continue
        out.append(
            Finding(
                kind="artist-note",
                layer=Layer.GUEST,
                summary=f"{item.get('kind', 'note')}: {text[:120]}",
                detail={
                    "note_kind": item.get("kind"),
                    "text": text,
                    "member": item.get("member"),
                },
                evidence="side-car format metadata (authored layer)",
                source_tool=source_tool,
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )
    return out


def _flag(target: str, reason: str, tool: str) -> Finding:
    return Finding(
        kind="re-deep-read",
        layer=Layer.GUEST,
        summary=f"java deep-read note for {Path(target).name}: {reason}",
        detail={"target": Path(target).name, "status": "flagged", "reason": reason},
        evidence=f"{tool} (degraded)",
        source_tool=f"{tool} (degraded)",
        confidence=Confidence.LOW,
        target_path=target,
    )


def build_java_deep_reader(url: str | None) -> JavaDeepReader:
    """Build the Java deep-reader bound to the configured side-car URL (or none)."""
    return JavaDeepReader(url)


__all__ = ["JavaDeepReader", "build_java_deep_reader"]
