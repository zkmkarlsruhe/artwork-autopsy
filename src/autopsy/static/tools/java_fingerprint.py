"""Static tool: ``java_fingerprint`` — PARSE-ONLY structural fingerprint of a Java artifact (DESIGN §4).

The deterministic, no-JVM half of the Java autopsy (analysis-arsenal §2/§6). Where ``runtime-dispatch``
answers *"is this the JVM?"* this tool answers *"WHICH Java, launched HOW, needing WHAT"* — from bytes
alone, in the slim worker (``zipfile`` + ``struct``, parse-never-execute — DESIGN §2.2 / §4). It never
runs the artwork, never shells out; a corrupt member is skipped, never fatal.

Handles ``.jar``/``.class``/``.jnlp``/``.war``/``.ear``. From the zip namelist + MANIFEST + the
``.class`` version words it emits normalized ``Finding`` objects covering:

  * NATIVE LIBS (``.dll``/``.so``/``.jnilib``/``.dylib``) with arch/bitness (PE/ELF/Mach-O header
    arithmetic — mirrors ``runtime.models._pe_class`` but extended to ELF/Mach-O + 32-vs-64) → a
    32-bit native lib PINS a 32-bit JRE (a hard host/guest fact).
  * BUNDLED JARS + MEDIA ASSETS (``reads`` edges — the referenced-resource surface).
  * MANIFEST EXTRAS: SplashScreen-Image, Sealed, Implementation-*/Specification-*, Application-Name/
    Permissions/Codebase (→ Web-Start era), MIDlet-* (→ J2ME).
  * ``.class`` MIN+MAX major/minor → the JDK era band (disambiguating the 0xCAFEBABE / Mach-O-FAT
    collision via the big-endian uint32 at offset 4 — the catalog's key gotcha).
  * ENTRY-POINT VERDICT: applet vs application vs Web-Start(JNLP) vs MIDlet.
  * SIGNING: ``META-INF/*.SF`` + ``*.RSA``/``*.DSA``/``*.EC`` → signer CN + validity (via
    ``cryptography`` when importable; degrades to algorithm-from-extension), flagging expired /
    weak-alg signatures.
  * OBFUSCATION heuristics: 1-char class names, missing ``LineNumberTable``/``SourceFile``,
    ProGuard/Allatori/Zelix markers.

The findings re-enter the deep-read routing + the ``java-report.json`` the :class:`JavaDeepReader`
assembles (frameworks, required-JRE verdict, run-recipe hints).
"""

from __future__ import annotations

import re
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool

_SRC = "java_fingerprint (python)"

#: Hard per-member decompression cap (bytes) for UNTRUSTED artwork zips — the zip-bomb DoS guard.
#: We NEVER inflate a whole member before slicing; every read is bounded to what the fingerprint
#: actually needs (larger than any real ``.class`` / MANIFEST / signature block, so real inputs are
#: untouched), so a crafted highly-compressed member can't OOM the analyzer.
_MEMBER_READ_CAP = 16 * 1024 * 1024  # 16 MiB


def _read_bounded(zf: zipfile.ZipFile, name: str, limit: int) -> bytes:
    """Read at most ``min(limit, _MEMBER_READ_CAP)`` bytes of member ``name`` (zip-bomb guard).

    ``zipfile.ZipFile.read(name)`` inflates the ENTIRE member into memory — a zip bomb / a huge
    declared member OOMs the analyzer (untrusted-artwork threat model). Instead open the member as a
    STREAM and decompress only the bytes we need. Raises the same errors ``read`` would (callers
    already guard); a member whose declared size dwarfs the cap is simply read up to the cap.
    """
    capped = max(0, min(limit, _MEMBER_READ_CAP))
    with zf.open(name) as fh:
        return fh.read(capped)


# ---------------------------------------------------------------------------
# .class version → JDK era (kept in sync with reason.java._CLASS_MAJOR_ERA).
# ---------------------------------------------------------------------------

_CLASS_MAJOR_JDK: dict[int, str] = {
    45: "JDK 1.0/1.1",
    46: "Java 1.2",
    47: "Java 1.3",
    48: "Java 1.4",
    49: "Java 5",
    50: "Java 6",
    51: "Java 7",
    52: "Java 8",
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


def _jdk_label(major: int) -> str:
    return _CLASS_MAJOR_JDK.get(major, f"JVM major {major}")


# ---------------------------------------------------------------------------
# Native-lib arch/bitness — PE / ELF / Mach-O header arithmetic (parse-never-execute).
# ---------------------------------------------------------------------------

_NATIVE_EXTS = (".dll", ".so", ".jnilib", ".dylib")

#: PE FILE_HEADER.Machine → (arch, bits).
_PE_MACHINE: dict[int, tuple[str, str]] = {
    0x014C: ("x86", "32"),
    0x0200: ("ia64", "64"),
    0x8664: ("x86-64", "64"),
    0x01C0: ("arm", "32"),
    0x01C4: ("armv7", "32"),
    0xAA64: ("arm64", "64"),
}
#: ELF e_machine → arch (bits come from EI_CLASS).
_ELF_MACHINE: dict[int, str] = {
    3: "x86",
    62: "x86-64",
    40: "arm",
    183: "arm64",
    20: "ppc",
    21: "ppc64",
    8: "mips",
    243: "riscv",
}
#: Mach-O cputype (low 24 bits) → arch; the 0x01000000 bit means 64-bit.
_MACHO_CPU: dict[int, str] = {7: "x86", 12: "arm", 18: "ppc"}


def _native_arch(head: bytes) -> tuple[str, str, str]:
    """Classify a native lib's leading bytes → (format, arch, bits).

    Header arithmetic only (no execution): PE Machine word, ELF EI_CLASS + e_machine, Mach-O
    magic/cputype, Mach-O-FAT (multi-arch). ``bits`` ∈ {"32","64","multi","unknown"} — a "32" here
    is what pins a 32-bit JRE. Returns ("unknown","unknown","unknown") on anything unrecognised.
    """
    if len(head) < 8:
        return ("unknown", "unknown", "unknown")
    # -- PE (MZ … PE\0\0) --
    if head[:2] == b"MZ" and len(head) >= 0x40:
        e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
        if len(head) >= e_lfanew + 6 and head[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
            machine = int.from_bytes(head[e_lfanew + 4 : e_lfanew + 6], "little")
            arch, bits = _PE_MACHINE.get(machine, ("unknown", "unknown"))
            return ("pe", arch, bits)
        return ("pe", "unknown", "unknown")
    # -- ELF --
    if head[:4] == b"\x7fELF":
        bits = {1: "32", 2: "64"}.get(head[4], "unknown")
        little = head[5] == 1
        e_machine = (
            int.from_bytes(head[18:20], "little" if little else "big") if len(head) >= 20 else 0
        )
        return ("elf", _ELF_MACHINE.get(e_machine, "unknown"), bits)
    # -- Mach-O thin (both byte orders) --
    magic = head[:4]
    macho_bits: dict[bytes, tuple[bool, str]] = {
        b"\xfe\xed\xfa\xce": (False, "32"),  # big-endian
        b"\xfe\xed\xfa\xcf": (False, "64"),
        b"\xce\xfa\xed\xfe": (True, "32"),  # little-endian
        b"\xcf\xfa\xed\xfe": (True, "64"),
    }
    if magic in macho_bits:
        little, bits = macho_bits[magic]
        cputype = int.from_bytes(head[4:8], "little" if little else "big") if len(head) >= 8 else 0
        arch = _MACHO_CPU.get(cputype & 0x00FFFFFF, "unknown")
        return ("mach-o", arch, bits)
    # -- Mach-O FAT / universal (0xCAFEBABE — collides with .class, but a native-ext file is Mach-O) --
    if magic == b"\xca\xfe\xba\xbe":
        nfat = int.from_bytes(head[4:8], "big")
        # A .class would have (minor<<16|major) here (≥45); a FAT header has a small nfat_arch.
        if nfat < 45:
            return ("mach-o-fat", f"{nfat} arch(es)", "multi")
    return ("unknown", "unknown", "unknown")


# ---------------------------------------------------------------------------
# .class version words.
# ---------------------------------------------------------------------------


def _class_version(head: bytes) -> tuple[int, int] | None:
    """A ``.class`` head → (major, minor) or ``None`` if not a Java class.

    Disambiguates the 0xCAFEBABE / Mach-O-FAT collision (catalog gotcha): a real class has
    ``major ≥ 45`` at the big-endian major word; a Mach-O FAT header's byte-4 uint32 is a small
    ``nfat_arch`` (realistically ≤ ~18), so major would read as garbage < 45.
    """
    if len(head) < 8 or head[:4] != b"\xca\xfe\xba\xbe":
        return None
    minor = int.from_bytes(head[4:6], "big")
    major = int.from_bytes(head[6:8], "big")
    if major < 45:  # not a shipping JDK major → almost certainly a Mach-O FAT collision
        return None
    return (major, minor)


# ---------------------------------------------------------------------------
# MANIFEST.MF parsing (72-col continuation lines).
# ---------------------------------------------------------------------------


def _parse_manifest(text: str) -> dict[str, str]:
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


# ---------------------------------------------------------------------------
# Media / asset extensions worth surfacing as reads edges.
# ---------------------------------------------------------------------------

_MEDIA_EXTS = (
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".bmp",
    ".tif",
    ".tiff",
    ".mov",
    ".mp4",
    ".avi",
    ".mpg",
    ".mpeg",
    ".swf",
    ".wav",
    ".mp3",
    ".aif",
    ".aiff",
    ".au",
    ".mid",
    ".ogg",
    ".txt",
    ".xml",
    ".properties",
    ".cfg",
    ".ini",
    ".dat",
    ".csv",
    ".obj",
    ".3ds",
    ".ttf",
    ".otf",
)

_OBFUSCATOR_MARKERS: tuple[tuple[str, str], ...] = (
    ("proguard", "ProGuard"),
    ("allatori", "Allatori"),
    ("zelix", "Zelix KlassMaster"),
    ("klassmaster", "Zelix KlassMaster"),
    ("yguard", "yGuard"),
)


# ---------------------------------------------------------------------------
# The tool.
# ---------------------------------------------------------------------------


@register_tool(
    name="java_fingerprint",
    phases=(1, 3),
    handles_ext=(".jar", ".class", ".jnlp", ".war", ".ear"),
    handles_mime=("application/java-archive", "application/x-java-archive"),
    description="Parse-only Java fingerprint: manifest/entry-verdict, class-era, signing, "
    "obfuscation, native-lib arch (32/64), bundled jars + media, Web-Start/MIDlet.",
)
def java_fingerprint(target: str, context: IntakeReport) -> list[Finding]:
    """Fingerprint a Java artifact from bytes → normalized Findings (never executes, never crashes)."""
    p = Path(target)
    if not p.is_file():
        return []
    ext = p.suffix.lower()
    try:
        if ext == ".jnlp":
            return _fingerprint_jnlp(target)
        if ext == ".class" or not zipfile.is_zipfile(target):
            return _fingerprint_bare_class(target)
        return _fingerprint_zip(target)
    except Exception as exc:  # a corrupt artifact must never fatal the static pass
        return [
            Finding(
                kind="note",
                layer=Layer.GUEST,
                summary=f"{p.name}: java_fingerprint could not parse ({exc})",
                detail={"target": p.name, "reason": str(exc)},
                evidence="java_fingerprint (degraded)",
                source_tool=_SRC,
                confidence=Confidence.LOW,
                target_path=target,
            )
        ]


# ---------------------------------------------------------------------------
# Bare .class on disk.
# ---------------------------------------------------------------------------


def _fingerprint_bare_class(target: str) -> list[Finding]:
    name = Path(target).name
    try:
        data = Path(target).read_bytes()
    except OSError:
        return []
    ver = _class_version(data[:8])
    if ver is None:
        return []
    major, minor = ver
    out = [
        Finding(
            kind="toolchain",
            layer=Layer.GUEST,
            summary=f"{name}: compiled for {_jdk_label(major)} (class major {major})",
            detail={
                "from": name,
                "format": "jvm-bytecode",
                "class_major_min": major,
                "class_major_max": major,
                "class_minor": minor,
                "jdk": _jdk_label(major),
                "preview": minor == 0xFFFF,
                "via": "class-version",
            },
            evidence=f"JVM .class version word major={major} minor={minor}",
            source_tool=_SRC,
            confidence=Confidence.HIGH,
            target_path=target,
        )
    ]
    obf = _obfuscation_from_classes(target, name, {name: data}, [])
    if obf is not None:
        out.append(obf)
    return out


# ---------------------------------------------------------------------------
# JNLP (Java Web Start) — pure XML parse.
# ---------------------------------------------------------------------------


def _fingerprint_jnlp(target: str) -> list[Finding]:
    """Parse a ``.jnlp`` descriptor → Web-Start entry verdict + codebase endpoint + jar deps."""
    name = Path(target).name
    text = Path(target).read_text("utf-8", errors="replace")
    root = ET.fromstring(text)  # local file, no DTD/external-entity resolution in ElementTree
    codebase = root.get("codebase") or ""
    href = root.get("href") or ""
    app = root.find("application-desc")
    main_class = app.get("main-class") if app is not None else None
    is_applet = root.find("applet-desc") is not None
    j2se = root.find(".//j2se")
    jre_version = j2se.get("version") if j2se is not None else None
    jars = [j.get("href", "") for j in root.findall(".//jar") if j.get("href")]
    verdict = "web-start-applet" if is_applet else "web-start-application"

    out: list[Finding] = [
        Finding(
            kind="entry-point",
            layer=Layer.GUEST,
            summary=f"{name}: Java Web Start {verdict} (JNLP)"
            + (f", main-class {main_class}" if main_class else ""),
            detail={
                "from": name,
                "verdict": verdict,
                "main_class": main_class,
                "kind": "jnlp",
                "jnlp_href": href,
                "required_jre": jre_version,
                "jars": jars,
                "via": "jnlp",
            },
            evidence="JNLP application/applet-desc",
            source_tool=_SRC,
            confidence=Confidence.HIGH,
            target_path=target,
        )
    ]
    if codebase.lower().startswith(("http://", "https://", "ftp://")):
        out.append(
            Finding(
                kind="dead-link",
                layer=Layer.NETWORK,
                summary=f"{name}: JNLP codebase {codebase}",
                detail={"url": codebase, "status": "likely-dead", "handling": "serve-from-archive"},
                evidence="JNLP codebase attribute",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    if jre_version:
        out.append(
            Finding(
                kind="dependency",
                layer=Layer.GUEST,
                summary=f"{name}: JNLP pins JRE {jre_version}",
                detail={"from": name, "required_jre": jre_version, "via": "jnlp-j2se"},
                evidence="JNLP <j2se version>",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    return out


# ---------------------------------------------------------------------------
# The main path — a .jar / .war / .ear zip.
# ---------------------------------------------------------------------------


def _fingerprint_zip(target: str) -> list[Finding]:
    name = Path(target).name
    findings: list[Finding] = []
    with zipfile.ZipFile(target) as zf:
        names = zf.namelist()

        # -- MANIFEST extras + Maven coordinate + entry hints --
        attrs: dict[str, str] = {}
        if "META-INF/MANIFEST.MF" in names:
            attrs = _parse_manifest(
                _read_bounded(zf, "META-INF/MANIFEST.MF", 1 << 20).decode("utf-8", "replace")
            )
        # The Maven descriptor is independent of the manifest — emit the metadata finding whenever
        # EITHER is present (a jar may self-declare a coordinate with a bare/absent manifest).
        findings += _manifest_extra_findings(target, name, attrs, _maven_coordinate(names))

        # -- .class version band + a class-bytes sample for obfuscation --
        class_members = [n for n in names if n.endswith(".class")]
        majors: list[int] = []
        minors: list[int] = []
        class_sample: dict[str, bytes] = {}
        for n in class_members[:400]:  # bounded sample — recon, not exhaustive
            try:
                data = _read_bounded(zf, n, _MEMBER_READ_CAP)
            except (OSError, zipfile.BadZipFile, RuntimeError):
                continue
            ver = _class_version(data[:8])
            if ver is None:
                continue
            majors.append(ver[0])
            minors.append(ver[1])
            if len(class_sample) < 24:
                class_sample[n] = data
        if majors:
            findings.append(_class_band_finding(target, name, min(majors), max(majors), minors))

        # -- native libs with arch/bitness --
        findings += _native_lib_findings(target, name, zf, names)

        # -- bundled jars + media assets --
        findings += _bundled_and_media_findings(target, name, names)

        # -- signing --
        findings += _signing_findings(target, name, zf, names)

        # -- obfuscation --
        obf = _obfuscation_from_classes(target, name, class_sample, names)
        if obf is not None:
            findings.append(obf)

        # -- entry-point verdict (applet vs application vs web-start vs MIDlet) --
        findings.append(
            _entry_verdict_finding(target, name, attrs, class_members, class_sample, names)
        )
    return findings


#: A jar's embedded Maven descriptor — ``META-INF/maven/<groupId>/<artifactId>/pom.properties`` (or
#: ``pom.xml``). A jar that CARRIES its own published Maven descriptor is a third-party library by its
#: OWN self-declaration — the strongest generic "this is a dependency" content signal (no hardcoded
#: library names; the coordinate is the jar's own).
_MAVEN_DESC = re.compile(r"^META-INF/maven/([^/]+)/([^/]+)/pom\.(?:properties|xml)$", re.IGNORECASE)


def _maven_coordinate(names: list[str]) -> str | None:
    """The jar's self-declared Maven coordinate ``groupId/artifactId`` from an embedded
    ``META-INF/maven/.../pom.properties|pom.xml``, or ``None`` when the jar carries no descriptor."""
    for n in names:
        m = _MAVEN_DESC.match(n)
        if m:
            return f"{m.group(1)}/{m.group(2)}"
    return None


def jar_self_declared_library(path: str) -> bool:
    """Whether a jar SELF-DECLARES as a third-party library — a published Maven coordinate OR a vendor
    manifest — the SAME content signal the commodity classifier consumes. CONTENT-based, so the verdict
    holds no matter WHERE the jar sits: a dep in ``lib/`` or a loose agent jar (byte-buddy) at the bundle
    root reads identically. The entry-point picker uses this to strike libraries from candidacy without a
    filename/position guess. Parse-only; never raises (a corrupt jar is simply "not a known library")."""
    from autopsy.domain.scoping import is_vendor_manifest

    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            if _maven_coordinate(names):
                return True
            if "META-INF/MANIFEST.MF" not in names:
                return False
            text = _read_bounded(zf, "META-INF/MANIFEST.MF", 1 << 20).decode("utf-8", "replace")
    except (zipfile.BadZipFile, OSError, KeyError):
        return False
    return is_vendor_manifest(_parse_manifest(text))


def _manifest_extra_findings(
    target: str, name: str, attrs: dict[str, str], maven_coordinate: str | None = None
) -> list[Finding]:
    """SplashScreen-Image / Sealed / Implementation-* / Web-Start / MIDlet MANIFEST extras + the jar's
    self-declared Maven coordinate (the content signal the commodity-scope classifier reads to tell a
    third-party library from the artist's own jar)."""
    out: list[Finding] = []
    extras: dict[str, object] = {}
    for key in (
        "SplashScreen-Image",
        "Sealed",
        "Implementation-Version",
        "Implementation-Title",
        "Implementation-Vendor",
        "Specification-Version",
        "Specification-Title",
        "Application-Name",
        "Permissions",
        "Codebase",
        "Created-By",
        "Build-Jdk",
        "Build-Jdk-Spec",
        # OSGi / JPMS provenance — a third-party library self-identifies here even without a Maven
        # descriptor (the commodity classifier's "vendor manifest" content signal).
        "Bundle-SymbolicName",
        "Bundle-Vendor",
        "Automatic-Module-Name",
    ):
        if attrs.get(key):
            extras[key] = attrs[key]
    if extras or maven_coordinate:
        detail: dict[str, object] = {"from": name, "manifest": extras, "via": "manifest"}
        if maven_coordinate:
            detail["maven_coordinate"] = maven_coordinate
        summary_bits = sorted(extras)
        if maven_coordinate:
            summary_bits = [f"maven:{maven_coordinate}", *summary_bits]
        out.append(
            Finding(
                kind="metadata",
                layer=Layer.GUEST,
                summary=f"{name}: MANIFEST extras ({', '.join(summary_bits)})",
                detail=detail,
                evidence="MANIFEST.MF main attributes + META-INF/maven descriptor",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    # J2ME MIDlet suite.
    midlets = {k: v for k, v in attrs.items() if k.startswith("MIDlet-")}
    if midlets:
        out.append(
            Finding(
                kind="runtime",
                layer=Layer.GUEST,
                summary=f"{name}: J2ME MIDlet suite ({len([k for k in midlets if k[7:8].isdigit()])} MIDlet(s))",
                detail={
                    "from": name,
                    "runtime": "J2ME / MIDP",
                    "midlet_attrs": midlets,
                    "via": "manifest-midlet",
                },
                evidence="MANIFEST MIDlet-* attributes",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    return out


def _class_band_finding(
    target: str, name: str, major_min: int, major_max: int, minors: list[int]
) -> Finding:
    preview = 0xFFFF in minors
    band = (
        _jdk_label(major_max)
        if major_min == major_max
        else f"{_jdk_label(major_min)} … {_jdk_label(major_max)}"
    )
    return Finding(
        kind="toolchain",
        layer=Layer.GUEST,
        summary=f"{name}: classes target {band} (major {major_min}-{major_max})",
        detail={
            "from": name,
            "format": "jvm-bytecode",
            "class_major_min": major_min,
            "class_major_max": major_max,
            "jdk_min": _jdk_label(major_min),
            "jdk_max": _jdk_label(major_max),
            "preview": preview,
            "via": "class-version",
        },
        evidence=f"JVM .class version words (major {major_min}-{major_max})",
        source_tool=_SRC,
        confidence=Confidence.HIGH,
        target_path=target,
    )


def _native_lib_findings(
    target: str, name: str, zf: zipfile.ZipFile, names: list[str]
) -> list[Finding]:
    natives = [n for n in names if Path(n).suffix.lower() in _NATIVE_EXTS]
    if not natives:
        return []
    inventory: list[dict[str, object]] = []
    bits_seen: set[str] = set()
    for n in natives:
        try:
            # Read past a PE's e_lfanew (typically 0x80-0x100) to reach FILE_HEADER.Machine — only
            # the first 4 KiB, streamed (never inflate the whole lib: a huge/bomb member would OOM).
            head = _read_bounded(zf, n, 4096)
        except (OSError, zipfile.BadZipFile, RuntimeError):
            head = b""
        fmt, arch, bits = _native_arch(head)
        inventory.append({"member": n, "format": fmt, "arch": arch, "bits": bits})
        if bits in ("32", "64", "multi"):
            bits_seen.add(bits)
    pins_32 = "32" in bits_seen and "64" not in bits_seen
    jre_bitness = (
        "32-bit JRE (native lib is 32-bit only)"
        if pins_32
        else "64-bit JRE ok"
        if bits_seen == {"64"}
        else "match JRE bitness to native lib (mixed/unknown)"
    )
    return [
        Finding(
            kind="native-dependency",
            layer=Layer.HOST,
            summary=f"{name}: {len(natives)} bundled native lib(s) → {jre_bitness}",
            detail={
                "from": name,
                "native_libs": inventory,
                "bits_seen": sorted(bits_seen),
                "jre_bitness_pin": jre_bitness,
                "via": "jni-native-header",
            },
            evidence="PE/ELF/Mach-O header arithmetic on bundled JNI libs",
            source_tool=_SRC,
            confidence=Confidence.HIGH,
            target_path=target,
        )
    ]


def _bundled_and_media_findings(target: str, name: str, names: list[str]) -> list[Finding]:
    out: list[Finding] = []
    bundled = sorted(n for n in names if n.lower().endswith(".jar"))
    if bundled:
        out.append(
            Finding(
                kind="dependency",
                layer=Layer.GUEST,
                summary=f"{name}: bundles {len(bundled)} jar(s)",
                detail={"from": name, "needs": bundled, "format": "jar", "via": "bundled-jars"},
                evidence="zip namelist (.jar members)",
                source_tool=_SRC,
                confidence=Confidence.HIGH,
                target_path=target,
            )
        )
    media = sorted(n for n in names if Path(n).suffix.lower() in _MEDIA_EXTS)
    if media:
        out.append(
            Finding(
                kind="file-reference",
                layer=Layer.GUEST,
                summary=f"{name}: {len(media)} bundled media/asset member(s)",
                detail={
                    "from": name,
                    "references": media[:200],
                    "count": len(media),
                    "via": "assets",
                },
                evidence="zip namelist (media/asset extensions)",
                source_tool=_SRC,
                confidence=Confidence.MEDIUM,
                target_path=target,
            )
        )
    return out


# ---------------------------------------------------------------------------
# Signing (META-INF/*.SF + *.RSA/*.DSA/*.EC).
# ---------------------------------------------------------------------------

_WEAK_SIG_ALGS = ("md5", "md2", "sha1")


def _signing_findings(
    target: str, name: str, zf: zipfile.ZipFile, names: list[str]
) -> list[Finding]:
    sf = [n for n in names if n.upper().startswith("META-INF/") and n.upper().endswith(".SF")]
    blocks = [
        n
        for n in names
        if n.upper().startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))
    ]
    if not sf and not blocks:
        return []
    ext_alg = {".RSA": "RSA", ".DSA": "DSA", ".EC": "EC"}
    alg = sorted({ext_alg.get(Path(b).suffix.upper(), "unknown") for b in blocks})
    detail: dict[str, object] = {
        "from": name,
        "signed": True,
        "signature_files": sf,
        "signature_blocks": blocks,
        "block_algorithms": alg,
        "via": "meta-inf-signature",
    }
    flags: list[str] = []
    signers = _parse_signers(zf, blocks)
    if signers:
        detail["signers"] = signers
        for s in signers:
            if s.get("expired"):
                flags.append(f"expired cert: {s.get('cn')}")
            sig_alg = str(s.get("sig_alg", "")).lower()
            if any(w in sig_alg for w in _WEAK_SIG_ALGS):
                flags.append(f"weak signature alg {s.get('sig_alg')}: {s.get('cn')}")
    if "DSA" in alg:
        flags.append("legacy DSA signing block")
    detail["flags"] = flags
    conf = Confidence.MEDIUM if not signers else Confidence.HIGH
    return [
        Finding(
            kind="signing",
            layer=Layer.GUEST,
            summary=f"{name}: signed jar ({'/'.join(alg) or 'unknown'})"
            + (f" — {len(flags)} flag(s)" if flags else ""),
            detail=detail,
            evidence="META-INF signature files",
            source_tool=_SRC,
            confidence=conf,
            target_path=target,
        )
    ]


def _parse_signers(zf: zipfile.ZipFile, blocks: list[str]) -> list[dict[str, object]]:
    """Extract signer CN + validity from PKCS#7 blocks via ``cryptography`` (degrades if absent)."""
    try:
        from cryptography.hazmat.primitives.serialization import pkcs7
        from cryptography.x509.oid import NameOID
    except Exception:
        return []
    import datetime

    now = datetime.datetime.now(datetime.UTC)
    signers: list[dict[str, object]] = []
    for b in blocks:
        try:
            der = _read_bounded(zf, b, 1 << 20)
            certs = pkcs7.load_der_pkcs7_certificates(der)
        except Exception:
            continue
        for cert in certs:
            try:
                cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
                cn = cn_attrs[0].value if cn_attrs else str(cert.subject.rfc4514_string())
                not_after = cert.not_valid_after_utc
                signers.append(
                    {
                        "cn": cn,
                        "not_before": cert.not_valid_before_utc.isoformat(),
                        "not_after": not_after.isoformat(),
                        "expired": not_after < now,
                        "sig_alg": cert.signature_algorithm_oid._name,
                        "block": b,
                    }
                )
            except Exception:
                continue
    return signers


# ---------------------------------------------------------------------------
# Obfuscation heuristics.
# ---------------------------------------------------------------------------


def _obfuscation_from_classes(
    target: str, name: str, class_sample: dict[str, bytes], names: list[str]
) -> Finding | None:
    """1-char class names + missing debug tables + known obfuscator markers → an obfuscation Finding."""
    signals: list[str] = []
    markers: list[str] = []

    # 1-char class basenames across the whole namelist (a.class, b.class, a/b/c.class).
    class_names = [n for n in (names or class_sample.keys()) if n.endswith(".class")]
    if class_names:
        one_char = [n for n in class_names if len(Path(n).stem) == 1 and "$" not in Path(n).stem]
        if len(one_char) >= 3 and len(one_char) >= len(class_names) * 0.25:
            signals.append(f"{len(one_char)}/{len(class_names)} classes have 1-char names")

    # Missing LineNumberTable / SourceFile in the sampled class bytes (stripped debug info).
    if class_sample:
        with_src = sum(1 for d in class_sample.values() if b"SourceFile" in d)
        with_lnt = sum(1 for d in class_sample.values() if b"LineNumberTable" in d)
        n = len(class_sample)
        if with_src == 0:
            signals.append(f"no SourceFile attribute in {n} sampled class(es)")
        if with_lnt == 0:
            signals.append(f"no LineNumberTable in {n} sampled class(es)")
        # Obfuscator name markers in the constant pools.
        blob = b"".join(class_sample.values()).lower()
        for needle, label in _OBFUSCATOR_MARKERS:
            if needle.encode() in blob and label not in markers:
                markers.append(label)

    if not signals and not markers:
        return None
    obfuscated = bool(markers) or len(signals) >= 2
    return Finding(
        kind="obfuscation",
        layer=Layer.GUEST,
        summary=f"{name}: {'obfuscated' if obfuscated else 'possible obfuscation'}"
        + (f" ({', '.join(markers)})" if markers else ""),
        detail={
            "from": name,
            "obfuscated": obfuscated,
            "signals": signals,
            "obfuscator_markers": markers,
            "via": "obfuscation-heuristics",
        },
        evidence="; ".join(signals + markers),
        source_tool=_SRC,
        confidence=Confidence.MEDIUM if obfuscated else Confidence.LOW,
        target_path=target,
    )


# ---------------------------------------------------------------------------
# Entry-point verdict.
# ---------------------------------------------------------------------------


def _entry_verdict_finding(
    target: str,
    name: str,
    attrs: dict[str, str],
    class_members: list[str],
    class_sample: dict[str, bytes],
    names: list[str],
) -> Finding:
    """Applet vs application vs Web-Start vs MIDlet, from MANIFEST + a class-bytes sniff."""
    main_class = attrs.get("Main-Class")
    midlet = any(k.startswith("MIDlet-") for k in attrs)
    web_start = bool(
        attrs.get("Application-Name") or attrs.get("Permissions") or attrs.get("Codebase")
    )
    # Applet sniff: any sampled class extends java/applet/Applet or java/applet/JApplet (superclass
    # reference lives as a UTF-8 constant in the pool).
    applet = any(
        b"java/applet/Applet" in d or b"javax/swing/JApplet" in d for d in class_sample.values()
    )

    if midlet:
        verdict, launch = "j2me-midlet", "J2ME/MIDP emulator (e.g. microemulator) — MIDlet suite"
        conf = Confidence.HIGH
    elif main_class:
        verdict = "application"
        launch = f"java -jar {name}  (Main-Class {main_class})"
        conf = Confidence.HIGH
    elif applet:
        verdict = "applet"
        launch = "CheerpJ Applet Runner (modern) OR period browser + Java plug-in (NPAPI)"
        conf = Confidence.MEDIUM
    elif web_start:
        verdict = "web-start"
        launch = "javaws / CheerpJ Web Start"
        conf = Confidence.MEDIUM
    else:
        verdict = "library-or-cp-launched"
        launch = f"java -cp {name} <Main-Class>  (no Main-Class in MANIFEST; needs a launcher)"
        conf = Confidence.LOW
    return Finding(
        kind="entry-verdict",
        layer=Layer.GUEST,
        summary=f"{name}: entry-point verdict = {verdict}",
        detail={
            "from": name,
            "verdict": verdict,
            "main_class": main_class,
            "applet": applet,
            "web_start": web_start,
            "midlet": midlet,
            "run_recipe_hint": launch,
            "class_count": len(class_members),
            "via": "entry-verdict",
        },
        evidence="MANIFEST Main-Class / Applet superclass sniff / Web-Start attrs",
        source_tool=_SRC,
        confidence=conf,
        target_path=target,
    )
