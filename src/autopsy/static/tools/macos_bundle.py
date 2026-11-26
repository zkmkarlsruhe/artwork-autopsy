"""Static tool: ``macos_bundle`` — the launch manifest of a Mac OS X bundle (``Contents/Info.plist``).

A bundle (``.app`` / ``.saver`` / ``.plugin`` / ``.bundle`` / ``.prefPane``) is a DIRECTORY; its code
is the extensionless Mach-O ``Contents/MacOS/<CFBundleExecutable>``. Info.plist says how that code
runs: ``CFBundlePackageType`` ``APPL`` is LAUNCHED, anything else (``BNDL``) is HOST-LOADED — a host
(ScreenSaverEngine via System Preferences, System Preferences itself, a host application) loads it
and instantiates ``NSPrincipalClass``; it is never double-clicked into running. The declared minimum
OS (``LSMinimumSystemVersion``) feeds the base-VM pick next to the Mach-O slices.

XML and binary plists both parse with stdlib ``plistlib``. Parse, never execute (DESIGN §2.2).
"""

from __future__ import annotations

import plistlib
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool
from autopsy.static.tools._capped_read import read_capped

#: An Info.plist is a few KiB; anything past this is not a manifest worth parsing.
_PLIST_CAP = 1024 * 1024

#: Bundle suffix → the host that loads a non-APPL bundle, and where it has to be installed.
_HOSTS = {
    ".saver": "ScreenSaverEngine via System Preferences (install into ~/Library/Screen Savers)",
    ".prefpane": "System Preferences (install into ~/Library/PreferencePanes)",
}


def read_bundle(plist: Path) -> dict[str, object] | None:
    """Launch facts of the bundle whose ``Contents/Info.plist`` is ``plist``, or ``None``.

    Paths are relative to the bundle's parent directory (``X.saver/Contents/MacOS/x``).
    """
    contents = plist.parent
    if plist.name != "Info.plist" or contents.name != "Contents":
        return None
    try:
        data = plistlib.loads(read_capped(plist, _PLIST_CAP))
    except (
        Exception
    ):  # untrusted bytes: expat, binary-plist and value errors all mean "not a manifest"
        return None
    if not isinstance(data, dict):
        return None
    exe_name = data.get("CFBundleExecutable")
    if not isinstance(exe_name, str) or not exe_name or "/" in exe_name or exe_name in (".", ".."):
        return None
    bundle = contents.parent
    package_type = str(data.get("CFBundlePackageType") or "")
    launched = package_type == "APPL" or (not package_type and bundle.suffix.lower() == ".app")
    return {
        "bundle": bundle.name,
        "executable": f"{bundle.name}/Contents/MacOS/{exe_name}",
        "executable_present": (contents / "MacOS" / exe_name).is_file(),
        "package_type": package_type or None,
        "principal_class": data.get("NSPrincipalClass"),
        "identifier": data.get("CFBundleIdentifier"),
        "min_os": data.get("LSMinimumSystemVersion"),
        "launch": "launched" if launched else "host-loaded",
        "host": None
        if launched
        else _HOSTS.get(bundle.suffix.lower(), "the host application that loads it"),
    }


def bundle_evidence(info: dict[str, object]) -> str:
    """One-line evidence for a parsed bundle (shared by the finding and the entry-point resolver)."""
    how = (
        "launched application"
        if info["launch"] == "launched"
        else f"HOST-LOADED, not launched — loaded by {info['host']}"
    )
    return (
        f"{info['bundle']}/Contents/Info.plist: CFBundleExecutable → {info['executable']}, "
        f"CFBundlePackageType={info['package_type']}, NSPrincipalClass={info['principal_class']}, "
        f"LSMinimumSystemVersion={info['min_os']} — {how}"
    )


@register_tool(
    name="macos_bundle",
    phases=(1,),
    handles_ext=(".plist",),
    description="Mac OS X bundle Info.plist: executable, APPL vs host-loaded, principal class, min OS.",
)
def macos_bundle(target: str, context: IntakeReport) -> list[Finding]:
    """One ``macos-bundle`` finding per bundle manifest; ``[]`` for any other plist."""
    info = read_bundle(Path(target))
    if info is None:
        return []
    # the executable's member path (the toolchain finding carries the same), so a bundle's minimum OS
    # attaches to ITS executable even when another bundle reuses the basename — and, as the target,
    # keeps the content-dedup key of two same-named bundles (old/X.app, new/X.app) apart
    exe_path = str(Path(target).parent / "MacOS" / Path(str(info["executable"])).name)
    return [
        Finding(
            kind="macos-bundle",
            layer=Layer.GUEST,
            summary=f"{info['bundle']}: {info['launch']} Mac OS X bundle ({info['package_type']})",
            detail={**info, "executable_path": exe_path},
            evidence=bundle_evidence(info),
            source_tool="macos_bundle (Info.plist)",
            confidence=Confidence.HIGH,
            target_path=exe_path,
        )
    ]


__all__ = ["bundle_evidence", "macos_bundle", "read_bundle"]
