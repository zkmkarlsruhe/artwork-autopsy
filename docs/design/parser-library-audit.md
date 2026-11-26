# Do our parsers duplicate a library that already exists?

Audit of the eight file-format tools written before the rule in `CONTRIBUTING-MODULES.md`
("search for a maintained library before writing a parser"). The rule came from a real miss: the
Amiga HUNK walker was ~100 hand-written lines duplicating `amitools`, which is maintained,
dependency-free and knew more block types than ours did.

Method: install each candidate in a throwaway venv and run it against real files from the corpus,
then compare with what our tool produces. Where no corpus file was available the entry says so
instead of guessing. Nothing was added to the project's dependencies for this audit.

Date: 2026-09-08.

| tool | candidate library | verdict |
|---|---|---|
| `mac_resource` | `rsrcfork` 1.8.0 | **keep ours** — measured equal |
| `amiga_iff` | `hachoir` 3.3.0 | **keep ours** — hachoir has no IFF/ILBM parser |
| `java_fingerprint` | `jawa` | **keep ours** — same answer, ours adds the verdict |
| `dvd_ifo` | none installable | **keep ours** — no maintained Python binding |
| `nes_rom` | none | **keep ours** — a 16-byte header needs no dependency |
| `hypercard_behavior` | none on PyPI | **keep ours** |
| `director_cast` | (ProjectorRays) | **already external** — we shell out to it |
| `quicktime` | `pymp4` | **untested** — no `.mov` in reach |

## What the measurements showed

**`mac_resource` vs `rsrcfork`.** Type for type identical on three real files: `MAXplay 3.0.rsrc`
47/47 and two of a work's own externals, 13/13 and 1/1 — same bytes, same MacRoman decoding, including the
work's own `VNS ` and `VNS∂` resources. A first comparison appeared to show a difference (`VNS¶` vs
`VNS∂`); that was my comparison script decoding as latin-1, not either parser. `rsrcfork` is the
better-documented implementation and worth remembering if the fork handling ever gets harder, but
switching today would add a dependency for an identical result.

**`amiga_iff` vs `hachoir`.** hachoir returns no parser at all for an Amiga ILBM frame — it tries
FAT12/16/32, ELF, Mach-O, NDS and gives up. Confirms the earlier finding that no usable IFF/ILBM
package exists on PyPI, which is why this reader was written by hand in the first place.

**`java_fingerprint` vs `jawa`.** Both read `Strata-1.250129.0.jar` and agree: class major
65 = Java 21. jawa gives a full class model (33 classes, constant pools, methods); our tool reads
the version bytes and then answers the conservation question — which JRE era this needs, whether
the jar is launchable or classpath-only, what media it bundles. Different jobs. If we ever need the
class graph itself (call sites, reflection), jawa is the right way in rather than growing our own.

**`dvd_ifo`.** `pydvdread` / `libdvdread` do not exist on PyPI; `dvdread` exists but fails to build
(a C extension needing libdvdread headers). Even if it built, it decodes navigation for PLAYBACK; we
need the program listing as conservation evidence, which is a different output.

**`nes_rom`, `hypercard_behavior`.** No maintained Python package. The iNES header is 16 bytes of
struct — a dependency would cost more than it saves.

**`director_cast`.** Already the pattern the rule asks for: the heavy lifting is ProjectorRays, an
external tool we drive; our code handles routing, persistence and findings.

## Left untested

`quicktime` against `pymp4` — no `.mov`/`.mp4` from the corpus was on this machine. `pymp4` is
construct-based and parses the atom tree; our tool walks atoms itself and answers behaviour
questions (self-loop, still frames, referenced files). The comparison is worth running on the bench
where the corpus lives, before either is trusted over the other.

## Conclusion

The rule was worth applying, and the answer this time is mostly "keep ours" — for a reason that is
itself the point: **the library owns the container, we own the judgement.** Parsing a resource fork
or a class header is solved work; deciding that `CCOD` means a 68k Max external, or that `hires+lace`
at 736x482 is NTSC overscan and identity-defining, is not something a format library will ever do.

The one case where a library clearly won (`amitools`) was a container format we had genuinely
re-implemented, badly. That is the shape to watch for.
