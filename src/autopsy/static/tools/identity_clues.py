"""Identity clues — the strings on a carrier that say what the work IS, gathered into one finding.

A disc names itself in many places nobody reads together: the volume name, a Read Me's first line
and © line, a Director movie's credits text member ("Design & Programming" / two names), the
file-info chunk every Director movie carries (licensed user of the authoring tool — kept apart as
``tool_licensees``, since it names who licensed the software, not who made or published the
work — and the authoring folder), the ``vers``
resource of a classic-Mac application (its Get Info string — often a © line or the registered
owner), an Info.plist copyright, the title / author fields embedded document metadata keeps, the
dates on the files. Each stays inert where it lies; together they are the first lead on who made
the work, who published it and when.

This module EXTRACTS them — never a judgement. Every clue carries its source member and the quoted
string it came from; which one names the artwork (and which names a bundled player or a library) is
the analyst's call. Patterns are generic (a © line, a "by" line, a role heading followed by its
value, an ISBN, an e-mail), never keyed to one work.

It is a KB-wide pass, not a per-member tool: it reads what earlier tools already extracted (shipped
documentation, embedded metadata, HyperStudio action text) next to the bytes nothing else keeps
(Director text members, ``VWFI``, ``vers``, the volume header), so the pipeline runs it once after
the deep reads (``identity-clues`` phase). Bounded: files walked, movies and resource forks read,
bytes in all, clues per kind, quote length.
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import struct
from collections import Counter
from datetime import UTC, datetime
from itertools import pairwise
from pathlib import Path

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer
from autopsy.static.tools._capped_read import read_capped
from autopsy.textutil import identity_value, mask_personal_contacts

_TOOL = "identity_clues (text patterns over names, credits, metadata)"

#: Bounds: files walked, Director movies parsed, resource forks read, bytes read in all, clues kept
#: per kind, characters per quote, distinct values per counted bucket.
_MAX_FILES = 50_000
_MAX_MOVIES = 800
_MAX_FORKS = 3000
_MAX_BYTES = 768 * 1024 * 1024
_MAX_MOVIE_BYTES = 32 * 1024 * 1024
_MAX_PER_KIND = 24
#: Candidates gathered per kind before ranking cuts them to ``_MAX_PER_KIND``.
_MAX_CANDIDATES = 4 * _MAX_PER_KIND
_MAX_QUOTE = 300
_MAX_BUCKET = 12

_YEAR = re.compile(r"(?<!\d)(?:19[5-9]\d|20[0-4]\d)(?!\d)")
_ISBN = re.compile(r"\bisbn(?:-1[03])?[\s:]*((?:97[89][\s-]?)?\d[\d\s-]{8,15}[\dXx])", re.I)
_ISSN = re.compile(r"\bissn[\s:]*(\d{4}-?\d{3}[\dXx])", re.I)
_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
_URL = re.compile(r"\b(?:https?://|www\.)[^\s\"'<>()]{3,200}", re.I)
_COPYRIGHT = re.compile(r"(?:©|\(c\)|\bcopyright\b|℗)", re.I)
#: "a CD-ROM by X", "made by X", "programmed by X" — and the few non-English forms readmes use.
_BY = re.compile(
    r"\b(?:an?\s+(?:cd-?rom|cd-?i|dvd|work|project|piece|film|game|program(?:me)?|"
    r"publication|production|installation|screensaver)\s+by|made by|produced by|created by|"
    r"written by|designed by|developed by|programm(?:ed)? by|published(?:\s+[\w\u2019'-]+){0,4}?\s+by|"
    r"co-?production (?:of|by|with)|directed by|edited by|"
    r"concept by|reali[sz]ed by|composed by|commissioned by|réalisé par|conçu par|édité par|"
    r"gemaakt door|uitgegeven door|ontwikkeld door|herausgegeben von|entwickelt von|gestaltet von)"
    r"\s+(?P<who>[^\n.;:]{2,120})",
    re.I,
)
#: Where a by-line's name ends: a joiner or a comma before a lower-case word ("X and commissioned
#: by …", "X for their show", "X, published …"), or a source-comment separator ("X -- http://…").
#: A name list keeps its capitalised joins ("A & B", "A and B", "Museum of Modern Art").
_WHO_END = re.compile(
    r"\s+(?:and|or|with|for|in|at|on|from|to|of|as)\s+(?=[a-z0-9])|,\s*(?=[a-z])|\s+--|\s+\|",
)
#: A title naming its maker: "<title> by <Name>" (a page or document title, embedded metadata).
_TITLE_BY = re.compile(r"^(?P<title>\S.{0,118}?)\s+by\s+(?P<who>[A-Z].{1,80})$")
#: The work's own web pages: their text and source comments are read like documentation (net art
#: credits itself on its pages, not in a Read Me). Shallowest first, bounded.
_PAGE_SUFFIXES = frozenset({".html", ".htm", ".shtml", ".xhtml"})
_MAX_PAGES = 200
_MAX_PAGE_BYTES = 512 * 1024
_HTML_COMMENT = re.compile(rb"<!--(.*?)-->", re.S)
#: Role words of a credits line ("Design & Programming", "Concept: …", "Publisher").
_ROLE_WORDS = (
    r"editorial|assistance|concept|design|designer|programming|programmer|code|coding|editing|editor|editors|edited|"
    r"production|producer|produced|sound|music|composer|photography|photographs|video|animation|"
    r"direction|director|idea|texts?|writer|author|authors|artists?|publisher|published|"
    r"publication|distribution|distributed|credits|thanks|co-?ordination|research|interface|"
    r"illustrations?|voice|translation|ontwerp|programmering|productie|uitgever|uitgave|redactie|"
    r"gestaltung|programmierung|produktion|herausgeber|verlag|réalisation|conception|éditeur|"
    r"éditions|musique|graphisme"
)
_ROLE = re.compile(rf"\b(?:{_ROLE_WORDS})\b", re.I)
_ROLE_INLINE = re.compile(
    rf"^\s*(?P<role>[^:\n]{{0,40}}\b(?:{_ROLE_WORDS})\b[^:\n]{{0,30}}):\s*(?P<v>\S.{{1,160}})$",
    re.I,
)
_PUBLISHER = re.compile(
    r"\b(?:publisher|published by|uitgever|uitgegeven door|verlag|herausgegeben|éditeur|"
    r"édité par|éditions|editions)\b",
    re.I,
)
#: Embedded-metadata keys that carry identity (ExifTool ``Group:Tag`` / Tika ``ns:key``, lowercased).
#: Software / producer keys are left out on purpose: they name the tool, not the work; so are
#: ``subject`` / keyword keys, which hold a keyword list ("Amsterdam, net art, domain, …").
_META_TITLE = re.compile(r"(?:^|:)(?:title|cfbundlename|cfbundledisplayname|volumename)$")
_META_NAME = re.compile(
    r"^(?:dc:creator|meta:author)$|(?:^|:)(?:author|artist|company|manufacturer|owner|publisher)$"
)
_META_RIGHTS = re.compile(
    r"(?:^|:)(?:copyright|rights|nshumanreadablecopyright|cfbundlegetinfostring)$"
)


#: A licence text by its file name (``LICENSE``, ``COPYING.txt``, ``gpl-3.0.txt``) …
_LICENCE_NAME = re.compile(
    r"^(?:licen[cs]e|copying|copyright|notice|unlicense|(?:a|l)?gpl)(?:[\s._-].*)?$", re.I
)
#: … or by its words: a licence title or a licence grant (what a software package's README says).
_LICENCE_TEXT = re.compile(
    r"\b(?:(?:lesser |library |affero )?general public licen[cs]e|permission is hereby granted"
    r"|apache licen[cs]e|mozilla public licen[cs]e|is licen[cs]ed under the"
    r"|released under the (?:gnu|mit|bsd|apache|mozilla)|licen[cs]ed under the (?:gnu|mit|bsd|apache))",
    re.I,
)
#: A first line naming a software PACKAGE and its version ("<Name> Class 1.6-beta", "<Name> v2.1").
_PACKAGE_HEAD = re.compile(
    r"\b(?:v|version\s*)?\d+\.\d+(?:\.\d+)*(?:-?(?:alpha|beta|rc)\d*)?\b", re.I
)
#: A document heading that names a KIND of document, not a work ("Installation Notes", "to do:").
_DOC_HEADING = re.compile(
    r"^(?:read\s*me|installation|install|notes?|to\s*-?\s*do|change\s*log|changes|history"
    r"|licen[cs]e|copying|usage|requirements|instructions|setup|contents|table of contents"
    r"|introduction|overview|description|documentation|faq|known (?:issues|bugs)|bugs|version)\b",
    re.I,
)
#: A name followed by a version number is a program ("<Browser> 4.0", "<Tool> v2"), not a maker.
_PROGRAM_NAME = re.compile(r"\s(?:v\.?\s?\d+|version\s*\d+|\d+\.\d+(?!\.\d))", re.I)


def _title_like(line: str, member: str) -> str:
    """``line`` as a title candidate, or ``""``: the raw Markdown heading marks go, and a line
    that is a document-kind heading, a label (``to do:``), code (``A = B``) or just the member's own
    file name is no title."""
    t = line.strip().lstrip("#").strip().strip("*_").strip()
    name = member.rsplit("/", 1)[-1]
    if (
        not t
        or t.endswith(":")
        or "__MSG_" in t  # an i18n placeholder of an extension manifest
        or re.search(r"[=<>{}\[\];|\\$]", t)
        or _DOC_HEADING.match(t)
        or t.casefold() in (name.casefold(), name.rsplit(".", 1)[0].casefold())
    ):
        return ""
    return t


#: A credits heading is words, not code: letters, spaces and the joiners of "Design & Programming".
_HEADING = re.compile(r"^[^\W\d_](?:[^\W\d_]|[\s&,/+'\u2019.-])*:?$")
_PUNCT = frozenset(".,;:-\u2013—&'\u2019\"()/@©®™!?#*+%[]<>=_~")


_JOINERS = re.compile(r"\b(?:and|en|und|et|e|y|of|the|by)\b|[&,/+:.'\u2019-]", re.I)


def _is_heading(line: str) -> bool:
    """A credits heading: a short line made of role words and joiners ("Concept, Editing, Design &
    Production"), at most one other word — not a prose line that happens to say "design"."""
    if len(line) > 60 or not _HEADING.match(line) or not _ROLE.search(line):
        return False
    if re.search(r"(?:[.,&/+-]|\b(?:and|of|the|by))\s*$", line, re.I):
        return False  # a fragment of a sentence broken over lines ("research and")
    return len(_JOINERS.sub(" ", _ROLE.sub(" ", line)).split()) <= 1


def _names_like(line: str) -> bool:
    """The value under a credits heading: short, capitalised, a list of names — not prose."""
    return (
        len(line) <= 100
        and len(line.split()) <= 14
        and line[:1].isupper()
        and not re.search(r"[a-z]{3}\. [A-Z]", line)  # two sentences, not a list of names
        and not _ROLE.fullmatch(line)
    )


def _plausible(line: str) -> bool:
    """Prose, not binary decoded as text: nearly every character a letter, digit, space or common
    punctuation (a text member carved from a binary cast decodes to noise that can hold a ©)."""
    good = sum(ch.isalnum() or ch.isspace() or ch in _PUNCT for ch in line)
    return good >= 0.9 * len(line)


def _quote(s: str) -> str:
    s = " ".join(s.split())
    return s if len(s) <= _MAX_QUOTE else s[: _MAX_QUOTE - 1] + "…"


#: Clue kinds that name a person or an organisation (``contacts`` is the one that may hold an address).
_PEOPLE_KINDS = frozenset({"credits", "copyrights", "names", "publishers"})


class _Clues:
    """The accumulator: one list per kind, deduplicated on (kind, normalised value)."""

    def __init__(self, library_dirs: frozenset[str] = frozenset()) -> None:
        self.kinds: dict[str, list[dict[str, object]]] = {}
        self._seen: dict[tuple[str, str], dict[str, object]] = {}
        self.years: dict[str, Counter[str]] = {}
        self.dropped = 0
        #: directories of a bundled third-party package: their docs name the package, not the work
        self.library_dirs = library_dirs

    def library(self, member: str) -> bool:
        """``member`` is a licence text or sits in a bundled third-party package."""
        m = str(member).replace("\\", "/")
        return bool(_LICENCE_NAME.match(m.rsplit("/", 1)[-1])) or any(
            _under(m, d) for d in self.library_dirs
        )

    def add(
        self, kind: str, value: str, source: str, member: str, quote: str = "", **extra: object
    ) -> None:
        if self.library(member):
            return
        # personal contact data (a photographer's street, mail and phone in an image's EXIF
        # copyright) never enters the record
        value = mask_personal_contacts(_quote(value)).strip(" ,;-\u2013")
        if kind in _PEOPLE_KINDS:  # a name, not how to reach that person (not even masked)
            value = identity_value(value)
        quote = mask_personal_contacts(quote)
        extra = {
            k: mask_personal_contacts(v) if isinstance(v, str) else v for k, v in extra.items()
        }
        if len(value) < 2:
            return
        key = (kind, value.casefold())
        if (hit := self._seen.get(key)) is not None:
            hit["also_in"] = int(hit.get("also_in", 0)) + 1  # type: ignore[call-overload]
            return
        bucket = self.kinds.setdefault(kind, [])
        if len(bucket) >= _MAX_CANDIDATES:
            self.dropped += 1
            return
        clue: dict[str, object] = {"value": value, "source": source, "member": member}
        if quote and _quote(quote) != value:
            clue["quote"] = _quote(quote)
        clue.update({k: v for k, v in extra.items() if v})
        bucket.append(clue)
        self._seen[key] = clue

    def rank(self) -> None:
        """Order each kind by how many clues their member holds (a credits screen or a colophon
        is dense; a passing "designed by" in an essay is not), first-seen order breaking ties,
        then cut to ``_MAX_PER_KIND``."""
        density = Counter(str(c["member"]) for v in self.kinds.values() for c in v)
        for bucket in self.kinds.values():
            bucket.sort(key=lambda c: -density[str(c["member"])])
            self.dropped += max(0, len(bucket) - _MAX_PER_KIND)
            del bucket[_MAX_PER_KIND:]

    def title(self, value: str, source: str, member: str) -> None:
        """A title candidate; a title naming its maker ("<title> by <Name>") is a credit too."""
        self.add("titles", value, source, member)
        if m := _TITLE_BY.match(" ".join(value.split())):
            who = _WHO_END.split(m.group("who"), 1)[0]
            self.add("credits", who, source, member, value, role="by")

    def year(self, year: str, source: str, member: str = "") -> None:
        if not (member and self.library(member)):
            self.years.setdefault(year, Counter())[source] += 1

    def text(self, text: str, source: str, member: str) -> None:
        """Pattern clues in free text: © lines, by-lines, role headings / inline roles, ISBN/ISSN,
        e-mail addresses and URLs."""
        lines = [ln.strip() for ln in text.replace("\r", "\n").split("\n")]
        filled = [ln for ln in lines if ln and _plausible(ln)]
        for i, ln in enumerate(filled):
            years = sorted(set(_YEAR.findall(ln)))
            if _COPYRIGHT.search(ln) and (
                years or "©" in ln
            ):  # a © line, not prose about copyright
                # no holder left ("copyright 2001-2025"): a year, not a name
                holder = identity_value(_YEAR.sub("", _COPYRIGHT.sub("", ln))).strip(" ,.:/&")
                self.add("copyrights", ln, source, member, years=years, holder=_quote(holder))
                for y in years:
                    self.year(y, f"© line ({source})", member)
            pos = 0
            while m := _BY.search(ln, pos):
                # the name ends where the by-line's clause does; the next by-line in the same
                # sentence ("made by X and commissioned by Y") is searched from there
                who = _WHO_END.split(m.group("who"), 1)[0]
                pos = m.start("who") + max(len(who), 1)
                if not re.sub(r"^the\s+", "", who, flags=re.I)[:1].isupper():
                    continue  # "made by means of …": a name or an organisation is capitalised
                if _PROGRAM_NAME.search(who.rstrip() + ln[m.start("who") + len(who) :][:8]):
                    continue  # "Created by <Browser> 4.0": the program that wrote the file
                self.add(
                    "credits",
                    who,
                    source,
                    member,
                    ln,
                    role=m.group(0)[: m.start("who") - m.start()].strip(),
                )
                for y in years:  # "made by X … for their show in January 2001"
                    self.year(y, f"credit line ({source})", member)
            inline = _ROLE_INLINE.match(ln)
            if (
                inline
                and _is_heading(inline.group("role").strip())
                and _names_like(inline.group("v"))
            ):
                kind = "publishers" if _PUBLISHER.search(inline.group("role")) else "credits"
                self.add(
                    kind, inline.group("v"), source, member, ln, role=inline.group("role").strip()
                )
            elif (
                _is_heading(ln)
                and not _COPYRIGHT.search(ln)
                and i + 1 < len(filled)
                and _names_like(filled[i + 1])
            ):
                # a heading line naming a role, its value on the next line ("Design & Programming" /
                # "<name> & <name>")
                kind = "publishers" if _PUBLISHER.search(ln) else "credits"
                self.add(kind, filled[i + 1], source, member, f"{ln} / {filled[i + 1]}", role=ln)
            for m in _ISBN.finditer(ln):
                self.add(
                    "identifiers",
                    "ISBN " + re.sub(r"[\s-]", "", m.group(1)).upper(),
                    source,
                    member,
                    ln,
                )
            for m in _ISSN.finditer(ln):
                self.add("identifiers", "ISSN " + m.group(1).upper(), source, member, ln)
            for m in _EMAIL.finditer(ln):
                self.add("contacts", m.group(0), source, member, ln)
            for m in _URL.finditer(ln):
                self.add("contacts", m.group(0).rstrip(".,;"), source, member, ln)


def _iso_volume(image: Path) -> dict[str, str]:
    """Volume / publisher / preparer / application ids and creation date of an ISO 9660 image's
    primary volume descriptor (sector 16), ``{}`` when the file is not one."""
    try:
        with image.open("rb") as fh:
            fh.seek(0x8000)
            pvd = fh.read(2048)
    except OSError:
        return {}
    if pvd[:6] != b"\x01CD001":
        return {}

    def field(a: int, b: int) -> str:
        return pvd[a:b].decode("latin-1").strip(" \x00")

    out = {
        "volume": field(40, 72),
        "publisher": field(318, 446),
        "preparer": field(446, 574),
        "application": field(574, 702),
        "created": field(813, 821),
    }
    return {k: v for k, v in out.items() if v}


def _volumes(kb: IntakeReport, clues: _Clues, root: Path) -> None:
    """Volume names and dates from what ``unpack`` recorded: the HFS catalog dump, or the ISO 9660
    descriptor of the image it expanded."""
    for f in kb.findings:
        if f.kind != "tree" or not isinstance(f.detail, dict):
            continue
        dest = str(f.detail.get("dest") or "")
        member = _rel(root, Path(dest.removesuffix(".unpacked"))) if dest else ""
        catalog = f.detail.get("hfs_catalog")
        if isinstance(catalog, str) and catalog:
            try:
                vol = json.loads(Path(catalog).read_text(encoding="utf-8")).get("volume") or {}
            except (OSError, ValueError, AttributeError):
                vol = {}
            if name := str(vol.get("name") or ""):
                clues.add("titles", name, "volume name (HFS)", member)
            for key in ("created", "modified"):
                if y := _YEAR.search(str(vol.get(key) or "")):
                    clues.year(y.group(0), f"volume {key} (HFS)")
        elif dest.endswith(".unpacked"):
            iso = _iso_volume(Path(dest.removesuffix(".unpacked")))
            if iso.get("volume"):
                clues.add("titles", iso["volume"], "volume name (ISO 9660)", member)
            if iso.get("publisher"):
                clues.add("publishers", iso["publisher"], "ISO 9660 publisher id", member)
            for key in ("preparer", "application"):
                if iso.get(key):
                    clues.add("owners", iso[key], f"ISO 9660 {key} id", member)
            if _YEAR.fullmatch(year := iso.get("created", "")[:4]):
                clues.year(year, "volume created (ISO 9660)")


def _catalog_entries(kb: IntakeReport) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for f in kb.findings:
        catalog = (
            f.detail.get("hfs_catalog") if f.kind == "tree" and isinstance(f.detail, dict) else None
        )
        if isinstance(catalog, str) and catalog:
            try:
                entries = json.loads(Path(catalog).read_text(encoding="utf-8")).get("entries") or []
            except (OSError, ValueError, AttributeError):
                continue
            out += [e for e in entries if isinstance(e, dict)][:_MAX_FILES]
    return out


def _file_dates(kb: IntakeReport, clues: _Clues, files: list[Path]) -> dict[str, object]:
    """Year histogram of the files' dates (HFS catalog created dates when there is a catalog, else
    modification times — a year at or after the run's own is the extraction's, not the work's) and
    the commonest Finder creator codes."""
    entries = _catalog_entries(kb)
    years: Counter[str] = Counter()
    creators: Counter[str] = Counter()
    if entries:
        for e in entries:
            if e.get("kind") == "file":
                if m := _YEAR.match(str(e.get("created") or "")):
                    years[m.group(0)] += 1
                if c := str(e.get("creator") or "").strip():
                    creators[c] += 1
        basis = "HFS catalog created dates"
    else:
        now = datetime.now(UTC).year
        for p in files:
            try:
                year = datetime.fromtimestamp(p.stat().st_mtime, UTC).year
            except (OSError, ValueError, OverflowError):
                continue
            if 1950 <= year < now:
                years[str(year)] += 1
        basis = "file modification times"
    for top, _n in years.most_common(3):
        clues.year(top, basis)
    return {
        "basis": basis,
        "years": dict(sorted(years.most_common(_MAX_BUCKET))),
        "creators": dict(creators.most_common(_MAX_BUCKET // 2 + 2)),
    }


def _documents(kb: IntakeReport, clues: _Clues) -> None:
    """Shipped documentation (``authored_docs``): its first line as a title candidate, the text's
    credit patterns, its extracted ISBNs."""
    for f in kb.findings:
        if f.kind != "authored-documentation" or not isinstance(f.detail, dict):
            continue
        member = str(f.detail.get("path") or f.target_path or "")
        text = str(f.detail.get("excerpt") or "")
        first = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
        if first and len(first) <= 120 and (title := _title_like(first, member)):
            clues.title(title, "document first line", member)
        clues.text(text, "shipped document", member)
        hints = f.detail.get("credits")
        for hint in hints if isinstance(hints, list) else []:
            if isinstance(hint, dict) and hint.get("isbn"):
                clues.add(
                    "identifiers",
                    f"ISBN {hint['isbn']}",
                    "shipped document",
                    member,
                    str(hint.get("sentence") or ""),
                )


def _metadata(kb: IntakeReport, clues: _Clues, root: Path) -> None:
    """Title / author / rights keys of the embedded metadata ExifTool and Tika extracted."""
    for f in kb.findings:
        if f.kind != "metadata" or not isinstance(f.detail, dict) or not f.target_path:
            continue
        if ".unpacked" not in f.target_path:
            continue  # the outer container itself (its file name is the depositor's, not the work's)
        member = _rel(root, Path(f.target_path))
        tags = f.detail.get("tags") or f.detail.get("metadata") or {}
        if not isinstance(tags, dict):
            continue
        for key, raw in tags.items():
            k = str(key).lower()
            if k.startswith(("file:", "x-tika:", "exiftool:")):
                continue
            for val in raw if isinstance(raw, list) else [raw]:
                v = str(val).strip()
                if not v or len(v) > 400 or not any(ch.isalpha() for ch in v):
                    continue
                if _META_RIGHTS.search(k):
                    years = sorted(set(_YEAR.findall(v)))
                    clues.add("copyrights", v, f"metadata {key}", member, years=years)
                    for y in years:
                        clues.year(y, "metadata rights", member)
                elif _META_TITLE.search(k) or (
                    k.endswith(("json:name", "rdf:name"))
                    and member.rsplit("/", 1)[-1].lower() in ("manifest.json", "install.rdf")
                ):  # a browser extension's manifest names the work
                    if title := _title_like(v, member):
                        clues.title(title, f"metadata {key}", member)
                elif _META_NAME.search(k):
                    clues.add("names", v, f"metadata {key}", member)


def _pages(kb: IntakeReport, clues: _Clues, files: list[Path], root: Path) -> int:
    """The work's own web pages: their visible text and their source comments, through the same
    patterns as shipped documentation (a net-art piece credits itself on its start page, "a project
    made by …", or in a comment in the page source). Pages already read as documentation are not
    read twice. Returns the bytes read."""
    from autopsy.static.tools.authored_docs import _html_text

    docs = {
        str(f.detail.get("path"))
        for f in kb.findings
        if f.kind == "authored-documentation" and isinstance(f.detail, dict)
    }
    pages = [p for p in files if p.suffix.lower() in _PAGE_SUFFIXES]
    read = 0
    for p in pages[:_MAX_PAGES]:
        member = _rel(root, p)
        if member in docs:
            continue
        try:
            data = read_capped(p, _MAX_PAGE_BYTES)
        except OSError:
            continue
        read += len(data)
        clues.text(_html_text(data), "page text", member)
        for m in _HTML_COMMENT.finditer(data):
            clues.text(m.group(1).decode("utf-8", "replace"), "page source comment", member)
    return read


def _bundles(kb: IntakeReport, clues: _Clues, root: Path) -> None:
    """Name, Get Info string and copyright of every Mac OS X bundle ``macos_bundle`` found."""
    for f in kb.findings:
        if f.kind != "macos-bundle" or not isinstance(f.detail, dict):
            continue
        exe = Path(str(f.detail.get("executable_path") or ""))
        plist = exe.parent.parent / "Info.plist" if exe.name else None
        if plist is None or not plist.is_file():
            continue
        try:
            data = plistlib.loads(read_capped(plist, 1024 * 1024))
        except Exception:  # untrusted bytes: any parse error means "no manifest"
            continue
        if not isinstance(data, dict):
            continue
        sources = [(_rel(root, plist), "Info.plist", data)]
        # the localized keys (name, Get Info string, copyright) often live only here
        for strings in sorted((plist.parent / "Resources").glob("*.lproj/InfoPlist.strings"))[:4]:
            sources.append((_rel(root, strings), "InfoPlist.strings", _strings_file(strings)))
        for member, label, keys in sources:
            for key in ("CFBundleName", "CFBundleDisplayName"):
                if isinstance(keys.get(key), str):
                    clues.add("titles", keys[key], f"{label} {key}", member)
            for key in ("NSHumanReadableCopyright", "CFBundleGetInfoString"):
                if isinstance(keys.get(key), str):
                    clues.text(keys[key], f"{label} {key}", member)


_STRINGS_PAIR = re.compile(r'"?(\w+)"?\s*=\s*"((?:[^"\\]|\\.)*)"\s*;')


def _strings_file(path: Path) -> dict[str, str]:
    """``key = "value";`` pairs of an old-style ``.strings`` file (UTF-16 with a BOM, else UTF-8)."""
    try:
        raw = read_capped(path, 256 * 1024)
    except OSError:
        return {}
    text = (
        raw.decode("utf-16", "replace")
        if raw[:2] in (b"\xff\xfe", b"\xfe\xff")
        else raw.decode("utf-8", "replace")
    )
    return {k: v.replace('\\"', '"') for k, v in _STRINGS_PAIR.findall(text)}


def _hyperstudio_text(kb: IntakeReport, clues: _Clues, root: Path) -> None:
    for f in kb.findings:
        if not isinstance(f.detail, dict) or f.detail.get("via") != "hyperstudio-resource-text":
            continue
        member = _rel(root, Path(f.target_path)) if f.target_path else ""
        texts = f.detail.get("texts")
        for t in (texts if isinstance(texts, list) else [])[:200]:
            clues.text(str(t), "HyperStudio action text", member)


def _info_list(blob: bytes) -> list[str]:
    """The strings of a Director info list (``VWFI``): u32 offset of the table, then at it a u16
    count, ``count + 1`` u32 offsets and the entries. File info entries 1-3 are the last saver, the
    creator (licensed user / organisation) and the authoring directory, each a Pascal string."""
    try:
        (table,) = struct.unpack_from(">I", blob, 0)
        (count,) = struct.unpack_from(">H", blob, table)
        count = min(count, 32)
        offs = struct.unpack_from(f">{count + 1}I", blob, table + 2)
    except struct.error:
        return []
    base = table + 2 + 4 * (count + 1)
    out: list[str] = []
    for a, b in pairwise(offs):
        raw = blob[base + a : base + b]
        if raw and 0 < raw[0] < len(raw):
            raw = raw[1 : 1 + raw[0]]  # a Pascal string (the entry may carry a pad byte)
        out.append(raw.decode("mac_roman", "replace").strip("\x00 "))
    return out


def _director(clues: _Clues, movies: list[Path], root: Path) -> int:
    from autopsy.readers.director_rifx import container_chunks, read_movie

    read = 0
    for p in movies:
        if read >= _MAX_BYTES:
            break
        try:
            with p.open("rb") as fh:
                data = fh.read(_MAX_MOVIE_BYTES)
        except OSError:
            continue
        read += len(data)
        chunks = container_chunks(data)
        if not chunks:
            continue  # afterburned / compressed movies keep their text in compressed chunks
        member = _rel(root, p)
        for tag, _cid, blob in chunks:
            if tag != "VWFI":
                continue
            info = _info_list(blob)
            # the licensed user of the Director copy that saved the movie: who LICENSED THE TOOL
            # (often the production house or a lab), never by itself the maker or the publisher
            for i, label in ((1, "last saved by"), (2, "created by")):
                if len(info) > i and info[i]:
                    clues.add(
                        "tool_licensees",
                        info[i],
                        f"Director file info ({label}; authoring-software licensee)",
                        member,
                    )
            if len(info) > 3 and info[3]:
                clues.add(
                    "authoring_paths", info[3], "Director file info (authoring folder)", member
                )
        for _name, _type, text in read_movie(chunks, data[:4] == b"RIFX").texts:
            clues.text(text, "Director text member", member)
    return read


def _vers(clues: _Clues, sidecars: list[Path], root: Path) -> int:
    """The Get Info strings of classic-Mac files (``vers`` resources 1 and 2): u16 version, stage,
    non-release, u16 region, then Pascal short and long version strings."""
    from autopsy.static.tools.mac_resource import resource_fork, resources

    read = 0
    for side in sidecars:
        if read >= _MAX_BYTES:
            break
        fork = resource_fork(str(side))
        read += len(fork)
        member = _rel(root, side.with_name(side.name[2:]))
        for _rid, body in resources(fork, "vers", 600, limit=4):
            if len(body) < 8:
                continue
            short_len = body[6]
            at = 7 + short_len
            long_s = body[at + 1 : at + 1 + body[at]] if at < len(body) else b""
            text = long_s.decode("mac_roman", "replace").strip()
            if not text or text == body[7:at].decode("mac_roman", "replace").strip():
                continue  # the long string only repeats the version number
            # the Get Info string: a © line, or the registered owner a projector maker stamps in
            if not _COPYRIGHT.search(text):
                clues.add("owners", text, "resource vers (Get Info string)", member)
            clues.text(text, "resource vers (Get Info string)", member)
    return read


def _rel(root: Path, p: Path) -> str:
    try:
        return Path(os.path.abspath(p)).relative_to(root).as_posix()
    except ValueError:
        return p.name


def _under(rel: str, root: str) -> bool:
    return rel == root or rel.startswith(root.rstrip("/") + "/")


def _walk(root: Path, exclude: tuple[str, ...]) -> tuple[list[Path], list[Path], list[Path], bool]:
    """Files, Director movies (RIFX/XFIR magic) and AppleDouble sidecars under ``root`` —
    shallowest first, OS cruft and excluded (opaque) subtrees skipped, bounded."""
    from autopsy.domain.graph import is_cruft_member

    files: list[Path] = []
    sidecars: list[Path] = []
    capped = False
    for dirpath, dirnames, names in os.walk(root):
        rel_dir = _rel(root, Path(dirpath)) if Path(dirpath) != root else ""
        dirnames[:] = sorted(
            d for d in dirnames if not any(_under(f"{rel_dir}/{d}".lstrip("/"), e) for e in exclude)
        )
        for n in sorted(names):
            if len(files) + len(sidecars) >= _MAX_FILES:
                capped = True
                break
            p = Path(dirpath) / n
            rel = _rel(root, p)
            if n.startswith("._"):
                sidecars.append(p)
            elif not is_cruft_member(rel) and p.is_file():
                files.append(p)
    depth = lambda p: (len(p.relative_to(root).parts), p.as_posix().lower())  # noqa: E731
    files.sort(key=depth)
    sidecars.sort(key=depth)
    movies: list[Path] = []
    for p in files:
        if len(movies) >= _MAX_MOVIES:
            capped = True
            break
        try:
            with p.open("rb") as fh:
                if fh.read(4) in (b"RIFX", b"XFIR"):
                    movies.append(p)
        except OSError:
            continue
    return files, movies, sidecars[:_MAX_FORKS], capped or len(sidecars) > _MAX_FORKS


def _library_dirs(kb: IntakeReport, root: Path, files: list[Path]) -> frozenset[str]:
    """Directories of a bundled THIRD-PARTY package, whose docs, pages and © lines name the
    package and its authors, never the work: below the copy's top folder, a folder holding a
    licence file (two or more folders down, not holding the entry point), a member other works of the corpus share (``member_prevalence``), or a Read Me
    that names a versioned package and grants a software licence ("<Name> Class 1.6-beta …
    Released under the GNU General Public License"); and the opaque bundled subtrees."""
    rels = [_rel(root, p) for p in files]

    def depth(d: str) -> int:
        return d.count("/") + 1 if d else 0

    top = min((r.rsplit("/", 1)[0] if "/" in r else "" for r in rels), key=depth, default="")
    dirs = {r.root for r in kb.opaque_subtrees if r.opaque}
    # a licence file two or more folders below the top, away from the entry point: a vendored
    # package's (the work's own licence sits at its top or beside its start file)
    entry = kb.entry_point.path if kb.entry_point is not None else ""
    dirs |= {
        d
        for r in rels
        if "/" in r
        and _LICENCE_NAME.match(r.rsplit("/", 1)[-1])
        and depth(d := r.rsplit("/", 1)[0]) >= depth(top) + 2
        and not _under(entry, d)
    }
    dirs |= {m.rsplit("/", 1)[0] for m, n in kb.member_prevalence.items() if n >= 2 and "/" in m}
    for f in kb.findings:
        if f.kind != "authored-documentation" or not isinstance(f.detail, dict):
            continue
        member = str(f.detail.get("path") or f.target_path or "")
        text = str(f.detail.get("excerpt") or "")
        first = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
        if "/" in member and (
            _LICENCE_TEXT.search(first)
            or (_PACKAGE_HEAD.search(first) and _LICENCE_TEXT.search(text))
        ):
            dirs.add(member.rsplit("/", 1)[0])
    return frozenset(d for d in dirs if d and d != top and not _under(top, d))


def identity_clues(kb: IntakeReport, root: Path) -> Finding | None:
    """ONE ``identity-clues`` finding for the bundle unpacked at ``root`` (``None`` when nothing on
    the carrier names anything)."""
    root = Path(os.path.abspath(root))  # member paths in findings are absolute
    exclude = tuple(r.root for r in kb.opaque_subtrees if r.opaque)
    files, movies, sidecars, capped = _walk(root, exclude) if root.is_dir() else ([], [], [], False)
    clues = _Clues(_library_dirs(kb, root, files))
    _volumes(kb, clues, root)
    _documents(kb, clues)
    read = _pages(kb, clues, files, root)
    _bundles(kb, clues, root)
    _metadata(kb, clues, root)
    _hyperstudio_text(kb, clues, root)
    read += _director(clues, movies, root)
    read += _vers(clues, sidecars, root)
    dates = _file_dates(kb, clues, files)
    if not clues.kinds:
        return None
    clues.rank()
    years = {y: dict(src.most_common(4)) for y, src in sorted(clues.years.items())}
    counts = {k: len(v) for k, v in clues.kinds.items()}
    span = f", years {min(years)}\u2013{max(years)}" if years else ""
    return Finding(
        kind="identity-clues",
        layer=Layer.GUEST,
        summary=(
            "identity clues on the carrier: "
            + ", ".join(f"{n} {k}" for k, n in sorted(counts.items()))
            + span
        ),
        detail={
            **clues.kinds,
            "years": years,
            "file_dates": dates,
            "scanned": {
                "files": len(files),
                "director_movies": len(movies),
                "resource_forks": len(sidecars),
                "bytes_read": read,
                "capped": capped or read >= _MAX_BYTES,
                "clues_dropped_over_bound": clues.dropped,
            },
            "note": (
                "extracted strings with their source member — candidates, not conclusions: a "
                "bundled player's or library's own credits sit beside the work's"
            ),
        },
        evidence=(
            "volume headers, shipped documentation, the work's web pages (text and source "
            "comments), embedded metadata, Info.plist, Director text "
            "members and file info, classic-Mac vers resources, HyperStudio action text — pattern "
            "extraction (© / by / role-heading / ISBN / e-mail / URL lines), quoted"
        ),
        source_tool=_TOOL,
        confidence=Confidence.MEDIUM,
    )
