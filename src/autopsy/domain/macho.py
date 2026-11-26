"""Mach-O magic sniffing — pure bytes, shared by detection (runtime), routing (readers), parsing
(static) and run-graph role promotion (domain), so all four agree on what a Mach-O image is.

0xCAFEBABE is both the Mach-O FAT header and the Java class magic; the word after it decides.
"""

from __future__ import annotations

#: Mach-O thin headers (32/64-bit, both byte orders) and FAT headers (FAT_MAGIC / FAT_MAGIC_64, and
#: their byte-swapped CIGAM forms).
_MACHO_THIN_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
)
FAT_MAGICS = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf", b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca")
#: ``nfat_arch`` ceiling: real universal binaries carry a handful of slices, a Java class header read
#: at the same offset is >= 45 (file(1) splits the shared 0xCAFEBABE magic the same way).
_MAX_FAT_ARCH = 20


def macho_kind(head: bytes) -> str:
    """``'thin'`` / ``'fat'`` / ``''`` — whether ``head`` starts a Mach-O image. A FAT magic counts only
    with a plausible ``nfat_arch`` (1..19), so a Java ``.class`` (same 0xCAFEBABE) is never Mach-O."""
    magic = head[:4]
    if magic in _MACHO_THIN_MAGICS:
        return "thin"
    if magic in FAT_MAGICS and len(head) >= 8:
        nfat = int.from_bytes(head[4:8], "big" if magic[0] == 0xCA else "little")
        if 0 < nfat < _MAX_FAT_ARCH:
            return "fat"
    return ""


__all__ = ["FAT_MAGICS", "macho_kind"]
