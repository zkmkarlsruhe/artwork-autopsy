"""``researcher-report.html`` / ``.pdf`` — the work explained to a person who has never seen the tool.

The technical annex (``report.html`` / ``report.pdf``) is the full record: every finding, graph and
table, written for the people who rebuild the work. This report is for the art historian, curator or
archivist: ~10-20 pages, plain language, every technical term explained on first use, and no internal
vocabulary (node ids, record paths, tool and phase names). It is rendered from the SAME manifest,
deterministically, and states where each fact comes from and how sure it is:

1. what the work is (title, maker, year, publisher - each with its source and confidence);
2. how it starts and how it runs;
3. what is on the disc (counts and durations, not file lists);
4. what it needs to run (only what the evidence backs, else "unknown");
5. what is at risk (observed risks, and clearly labelled inferred ones - never a catalogue template);
6. open questions, each with what would answer it;
7. how this report was made.

Page 1 answers "what is this work and how does it start" from the four synthesis answers.

Pure apart from the ``dot`` subprocess for the one overview figure; the PDF lives in
:mod:`autopsy.report.pdf`.
"""

from __future__ import annotations

import html
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from pathlib import PurePosixPath
from typing import Any

from autopsy import __version__
from autopsy.domain.enums import AnswerStatus, Authority
from autopsy.domain.graph.projection import (
    _PACKAGE_VERSION_RE,
    is_default_base_vm,
    specific_runtime_label,
)
from autopsy.domain.model import IntakeReport, KBBundle, NetworkUse
from autopsy.domain.network_profile import (
    classify_network_use,
    computed_clause,
    network_answer_conflict,
    strip_mentioned_hosts,
)
from autopsy.domain.phases.gates import SCOPE_DECIDED_WORDS, SCOPE_OPEN_WORDS
from autopsy.domain.phases.synthesis import (
    NET_REPLACED,
    align_answers,
    as_dict,
    bind_fetch_kind,
    claim_evidence,
    clean_creator,
    clue_tokens,
    copy_members,
    drop_label_sentences,
    drop_local_fetch_claims,
    fetch_clause,
    finder_on_disc,
    mark_unsupported_claims,
    methods_only,
    network_wording_fault,
    relevant_identity_research,
    report_fact_table,
    scope_decided,
    server_scripts,
    states_start,
)
from autopsy.domain.phases.synthesis import (
    network_answer as synthesis_network_answer,
)
from autopsy.domain.runbook import _verify_text, build_runbook
from autopsy.domain.summary import network_line as summary_network_line
from autopsy.report.svg_render import render_dot_svg
from autopsy.textutil import identity_value, mask_personal_contacts, readable_text

HTML_NAME = "researcher-report.html"
PDF_NAME = "researcher-report.pdf"

# ---------------------------------------------------------------------------
# Plain language: strip the tool's internal vocabulary, explain technical terms once
# ---------------------------------------------------------------------------

#: Tokens that only make sense inside the tool. A sentence carrying one is about the tool, not the
#: work, and is dropped from reader text (lowercase match).
_TOOL_SENTENCE = (
    "side-car",
    "sidecar",
    "pyghidra",
    "projectorrays",
    "judge it",
    "design §",
    "gwdg",
    "deep-read",
    "deep read",
    "llm",
    "catalog template",
    "grounding",
    "hallucinat",
    "citation",
    "finding",
    "code reader",
    "parsed",
    "decompil",
    "wikidata",
    "fact table",
    "behavior map",
    "behaviour map",
    "run graph",
    "node",
    "template",
    "content-id",
    "content-group",
    "analyst",
    "extraction",
    "analyzed",
    "analysed",
    "examined",
)

#: Record paths, node ids and job ids -> nothing; the tool's unpack suffix -> nothing.
_STRIP = (
    re.compile(r"/state/\S*"),
    re.compile(r"\b(?:behavior|behaviour|component|file|endpoint|seam|net):[^\s,;)]+"),
    re.compile(r"\bjob-[0-9a-f]{6,}\b"),
    re.compile(r"[^\s/'\"(]*?\.(?:zip|iso|img|dmg|toast|bin|cdr|tar|gz|7z|sit|hqx)\.unpacked/"),
    re.compile(r"\.director-cast-\d+\.dir\b"),
    re.compile(r"\.unpacked\b"),
    # key=value tool notation (creator=PJ93); a capitalised key is the work's own mapping
    # (``LI=flamingo``, a tag rendered as a creature) and stays
    re.compile(r"(?<![\w<])[a-z_][a-z0-9_]*=[^\s,;)]+"),
)
#: Debris the strips leave behind: empty quotes / brackets, doubled separators.
_DEBRIS = (
    (re.compile(r"''|\"\""), ""),
    (re.compile(r"\(\s*(?:e\.g\.)?[\s,;]*\)"), ""),
    (re.compile(r"\(\s*[,;]\s*"), "("),
    (re.compile(r"\s*[,;]\s*\)"), ")"),
    (re.compile(r",\s*(?:,\s*)+"), ", "),
)

#: Internal phrases -> plain words (case-insensitive, applied in order).
_PHRASES = (
    (r"\bverify in rvmc\b", "check in a live run"),
    (r"\bin rvmc\b", "in a live run"),
    (r"\brvmc\b", "a live run"),
    (r"\bauthoritative\s+", ""),
    (r",?\s*taken after the final graph", ""),
    # the network-scope gate's risk line as records before its plain wording carry it
    (
        r"\b(\d+) fetched network endpoint\(s\) in \d+ cluster\(s\) across (\d+) host\(s\) "
        r"exceed the auto-eval threshold\s*\W+\s*a researcher must scope which are "
        r"artwork-essential",
        r"the work fetches pages from \2 web hosts while it runs (\1 addresses); which of these "
        r"the work needs is open",
    ),
    (r"\bresolved network endpoints?(?:\(s\))?", "internet addresses the work contacts"),
    (r"\bnetwork endpoints?(?:\(s\))?", "internet addresses"),
    (r"\b(?:an?\s+)?opaque (?:dependency|dependencies)\b", "bundled support files"),
    (r"\ban opaque\b", "a bundled"),
    (r"\bopaque\b", "bundled"),
    (r"\bllm-fallback\b", "a reading by the analysis"),
    (r"\bUNRESOLVED\b", "unconfirmed"),
    (r"\bclassic_mac_application\b", "classic Macintosh program"),
    (r"\bentry point\b", "starting program"),
    (r"\bdeterministically\b", "directly from the files"),
    (r"\bdeterministic\b", "file-based"),
    (r"\bthe work's own projector\b", "the work's own program"),
    (r"\bbundle\b", "delivery"),
)
_PHRASES_RE = tuple((re.compile(p, re.IGNORECASE), r) for p, r in _PHRASES)

#: The analyst's tools (``autopsy.ai.investigate.tools._TOOLS``) in a researcher's words: what the
#: tool consults, and what its failure means for the work. An analyst's open question quotes them
#: ("… — check_archive failed").
_READ = ("the file", "the file could not be read in full")
_MAP = ("the map of the work's parts", "the map of the work's parts could not be consulted")
_ASK = ("the question to the researcher", "the researcher could not be asked")
_TOOL_WORDS: dict[str, tuple[str, str]] = {
    "check_archive": (
        "the web archive",
        "the web archive could not be queried for these addresses",
    ),
    "resolve_archive": (
        "the web archive",
        "the web archive could not be queried for these addresses",
    ),
    "research_identity": (
        "the library and catalogue search",
        "the library and catalogue search could not be run",
    ),
    "list_tree": ("the file listing", "the file listing could not be read"),
    "grep_sources": _READ,
    "read_slice": _READ,
    "deep_read": _READ,
    "unpack": ("the packed file", "the packed file could not be opened"),
    "entry_candidates": _MAP,
    "top_by_rank": _MAP,
    "get_node": _MAP,
    "neighbors": _MAP,
    "think": ("the analysis' notes", "the analysis could not finish this point"),
    "note_finding": ("the analysis' notes", "the analysis could not finish this point"),
    "record_endpoint": ("the address list", "the address could not be recorded"),
    "record_unknown": ("the analysis' notes", "the analysis could not finish this point"),
    "resolve_unknown": ("the analysis' notes", "the analysis could not finish this point"),
    "ask_researcher": _ASK,
    "check_messages": _ASK,
}
_TOOL_ALT = "|".join(sorted(map(re.escape, _TOOL_WORDS), key=len, reverse=True))
_TOOL_FAIL = re.compile(
    rf"`?\b({_TOOL_ALT})\b(?:\(\))?`?(?:\s+(?:call|tool|lookup|query))?\s+(?:failed|errored"
    r"|timed out|(?:was|is) unavailable|returned (?:nothing|no results?)|did not (?:work|succeed))",
    re.IGNORECASE,
)
#: A bare tool name (only the ``snake_case`` ones: ``unpack`` or ``think`` are English words).
_TOOL_BARE = re.compile(
    rf"`?\b({'|'.join(sorted((re.escape(t) for t in _TOOL_WORDS if '_' in t), key=len, reverse=True))})"
    r"\b(?:\(\))?`?"
)


#: The analyst's lead sections (``autopsy.ai.investigate.leads``, written in capitals) in a
#: researcher's words — an open question quotes them ("flagged in NETWORK SCOPE").
_SECTION_WORDS: dict[str, str] = {
    "MANDATORY NETWORK REVIEW": "the review of every address in the code",
    "NETWORK ENDPOINT CLUSTERS": "the groups of similar addresses",
    "NETWORK SCOPE": "the addresses too many to check one by one",
    "RESEARCHER SCOPE": "the researcher's choice of addresses",
    "ACTIONABLE UNKNOWNS": "the parts of the work that reach out",
    "ENDPOINT PROVENANCE": "the record of where each address came from",
    "ENTRY UNDECIDED": "the open question of the starting file",
    "FINDER LAYER": "the Finder window layout",
    "IDENTITY CLUES": "the clues to the work's identity",
    "SERVER-SIDE / CONTROL FLOW": "the review of the server-side code",
    "SHIPPED DOCUMENTATION": "the documentation shipped with the work",
    "UNREACHED": "the files no start path reaches",
}
_SECTION_RE = re.compile(
    r"(?:\bthe\s+)?(?:‼\s*)?(?<![\w-])("
    + "|".join(re.escape(k) for k in sorted(_SECTION_WORDS, key=len, reverse=True))
    + r")(?![\w-])(?:\s+(?:section|block|lead|list)\b)?"
)


def _tool_words(text: str) -> str:
    text = _TOOL_FAIL.sub(lambda m: _TOOL_WORDS[m.group(1).lower()][1], text)
    text = _SECTION_RE.sub(lambda m: _SECTION_WORDS[m.group(1)], text)
    return _TOOL_BARE.sub(lambda m: _TOOL_WORDS[m.group(1).lower()][0], text)


#: ``HOST_LAYER``-style internal section tags.
_TAG = re.compile(r"\b[A-Z][A-Z0-9]+(?:_[A-Z0-9]+)+\b")
_SENTENCE = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9*\"'(])")

#: Technical terms explained in brackets on their FIRST use in the report (generic vocabulary of
#: born-digital works, never facts about one work). Longest first, so a phrase wins over its word.
GLOSSARY: tuple[tuple[str, str], ...] = (
    ("Classic Mac OS", "the Macintosh operating system before Mac OS X, up to Mac OS 9"),
    ("Mac OS X", "Apple's operating system from 2001 on, later called macOS"),
    (
        "resource fork",
        "a hidden second part of a classic Macintosh file that holds icons, "
        "sounds or program code; copying the file to another system usually loses it",
    ),
    ("AppleDouble", "a way of keeping a Macintosh file's hidden parts in a separate '._' file"),
    ("colour depth", "how many colours the screen shows at once; 8-bit means 256 colours"),
    ("System Folder", "the folder that holds the classic Macintosh operating system"),
    ("Director", "Macromedia Director, a 1990s authoring program for interactive multimedia"),
    (
        "projector",
        "a self-running program made with Director that plays the work without the "
        "authoring software",
    ),
    ("Shockwave", "the web version of Director's player"),
    ("Lingo", "the scripting language of Director"),
    ("Xtra", "a plug-in that extends Director"),
    ("QuickTime", "Apple's system software for playing video and sound"),
    ("HyperStudio", "a 1990s authoring program for multimedia made of linked cards"),
    ("HyperCard", "Apple's 1987 authoring program for linked cards"),
    ("stack", "a HyperStudio or HyperCard document: a set of cards the viewer clicks through"),
    ("Finder", "the Macintosh program that shows the desktop, folders and icons"),
    ("emulator", "software that imitates an old computer, player or plug-in on a new system"),
    ("codec", "the method used to compress video or sound"),
    ("Cinepak", "a video compression method common on 1990s CD-ROMs"),
    ("fps", "frames per second, the speed of an animation"),
    ("tempo", "the playback speed a Director file sets for itself"),
    ("OpenGL", "a standard way for programs to draw graphics"),
    ("MSI", "a Windows installer package"),
    ("Mach-O", "the program file format of Mac OS X"),
    ("PowerPC", "the processor family in Macintosh computers from 1994 to 2006"),
    ("68k", "the Motorola 68000 processor family in Macintosh computers until about 1995"),
    ("runtime", "the player or system software a work needs in order to run"),
    ("HFS", "the classic Macintosh disk format"),
)
#: Spelling variants matched as the same term.
_GLOSS_VARIANTS = {"colour depth": r"colou?r depth", "emulator": r"emulat(?:or|ion)"}
_GLOSS_RE = tuple(
    (
        term,
        re.compile(
            rf"(?<![\w-])(?:{_GLOSS_VARIANTS.get(term, re.escape(term))})s?(?![\w-])",
            re.IGNORECASE,
        ),
        expl,
    )
    for term, expl in GLOSSARY
)


def plain(text: str) -> str:
    """``text`` (often model-written) in reader language: tool-internal sentences dropped, record
    paths / ids stripped, internal phrases replaced. Never adds facts."""
    text = _tool_words(readable_text(str(text or "")))
    for rx in _STRIP:
        text = rx.sub("", text)
    for rx, repl in _PHRASES_RE:
        text = rx.sub(repl, text)
    text = _TAG.sub(lambda m: m.group(0).replace("_", " ").lower(), text)
    for rx, repl in _DEBRIS:
        text = rx.sub(repl, text)
    lines: list[str] = []
    for line in text.splitlines():
        parts = _SENTENCE.split(line)
        kept = [s for s in parts if not any(t in s.lower() for t in _TOOL_SENTENCE)]
        dropped_first = any(t in parts[0].lower() for t in _TOOL_SENTENCE)
        if kept and dropped_first and (m := _ITEM_HEAD.match(parts[0])):
            # the list item's first sentence went, its marker and label stay: the rest of the item
            # is still an item, not a stray paragraph under an intro that announced a list
            kept[0] = m.group(0) + kept[0]
        lines.append(" ".join(kept).rstrip())
    return re.sub(r"[ \t]{2,}", " ", "\n".join(lines)).strip()


def is_about_the_tool(text: str) -> bool:
    """Whether an open question/unknown is about the tool's own coverage, not the work."""
    low = str(text).lower()
    return any(t in low for t in _TOOL_SENTENCE) or bool(_TAG.search(str(text)))


#: Words before a term that leave it a common noun ("an emulator", "the runtime").
_DETERMINERS = frozenset({"a", "an", "the", "this", "that", "its", "their", "any", "no", "one"})


def _gloss_fits(text: str, start: int) -> bool:
    """Whether a glossary term at ``start`` stands in running prose in its common sense: not inside
    an aside or enumeration in brackets ("(e.g. Ruffle, a Pulse 3D emulator)"), and not the head
    of a product name ("Pulse 3D emulator", "Java runtime") — there the generic explanation reads
    as a fact about that product, often a wrong one."""
    before = text[:start]
    line = before.rsplit("\n", 1)[-1]
    if line.count("(") > line.count(")"):
        return False
    prev = re.search(r"([\w.+-]+)\s+$", line)
    if prev is None:
        return True
    word = prev.group(1)
    if word.lower() in _DETERMINERS:
        return True
    return not (word[:1].isupper() or any(c.isdigit() for c in word))


class _Glossary:
    """Adds the explanation after the first use of each glossary term across the whole report, in
    running prose only (:func:`_gloss_fits`; list items are left alone by :func:`prose`)."""

    def __init__(self) -> None:
        self.seen: set[str] = set()

    def __call__(self, text: str) -> str:
        # Matched on the ORIGINAL text, inserted back to front: a term inside an explanation is
        # never explained again, and two terms never overlap.
        hits: list[tuple[int, int, str]] = []
        for term, rx, expl in _GLOSS_RE:
            if term.lower() in self.seen:
                continue
            m = next(
                (
                    m
                    for m in rx.finditer(text)
                    if all(m.end() <= a or m.start() >= b for a, b, _ in hits)
                    and _gloss_fits(text, m.start())
                ),
                None,
            )
            if m is not None:
                self.seen.add(term.lower())
                hits.append((m.start(), m.end(), expl))
        for _a, end, expl in sorted(hits, reverse=True):
            text = f"{text[:end]} ({expl}){text[end:]}"
        return text


_BOLD = re.compile(r"\*\*(.+?)\*\*")
_ITALIC = re.compile(r"(?<![\w*])[*_](?!\s)(.+?)(?<!\s)[*_](?![\w*])")
_LIST = re.compile(r"^\s*(?:[-*•]|\d+[.)])\s+")
_DANGLING_COLON = re.compile(r":((?:</b>|</strong>|</em>|</i>)*)</p>$")
#: A list item's marker and its bold label (``- **Runtime**:``), kept when its first sentence goes.
_ITEM_HEAD = re.compile(r"^\s*(?:[-*•]|\d+[.)])\s+(?:\*\*[^*\n]+\*\*:?\s*)?")


def _inline_md(text: str) -> str:
    # Masked BEFORE the markup: ``**Phone:** 0721 …`` rendered is ``<b>Phone:</b> 0721 …``.
    out = html.escape(mask_personal_contacts(text), quote=False)
    out = _BOLD.sub(r"<b>\1</b>", out)
    return _ITALIC.sub(r"<i>\1</i>", out)


def prose(text: str, gloss: _Glossary) -> str:
    """Model-written markdown-ish prose -> safe HTML paragraphs and lists, in reader language."""
    out: list[str] = []
    items: list[str] = []
    for line in plain(text).splitlines():
        if not line.strip():
            continue
        if _LIST.match(line):  # a list item is no running prose: no explanation inserted
            items.append(f"<li>{_inline_md(_LIST.sub('', line))}</li>")
            continue
        if items:
            out.append("<ul>" + "".join(items) + "</ul>")
            items = []
        out.append(f"<p>{_inline_md(gloss(line.strip()))}</p>")
    if items:
        out.append("<ul>" + "".join(items) + "</ul>")
    # a paragraph announcing a list ("To reconstruct it you need:") that no list follows — a
    # heading line came first, or the list was cut — never ends on its colon
    for i, block in enumerate(out):
        nxt = out[i + 1] if i + 1 < len(out) else ""
        if not nxt.startswith("<ul>"):
            out[i] = _DANGLING_COLON.sub(r".\1</p>", block)
    return "".join(out)


def _join_items(items: list[str]) -> str:
    """List items as one run of text; an item that heads a sub-list ("Runtimes:") runs into its
    first sub-item instead of taking a ';' after its colon."""
    out = ""
    for it in items:
        out += ("" if not out else " " if out.endswith(":") else "; ") + it
    return out.rstrip(":")


def _list_lead(text: str) -> str:
    """The first three items of an answer that is all list, as one sentence ("" when none)."""
    lines = [p.strip() for p in plain(text).split("\n") if _LIST.match(p)]
    items = [_BOLD.sub(r"\1", _LIST.sub("", p)).rstrip(".") for p in lines[:3]]
    lead = _first_paragraph(_join_items(items) + ".") if items else ""
    return lead[:1].upper() + lead[1:]


def _first_paragraph(text: str, limit: int = 420, keep: Callable[[str], bool] | None = None) -> str:
    """The lead of an answer: its first paragraph ``keep`` accepts, cut at a sentence end under
    ``limit`` chars. A paragraph that only announces a list ("…the following:") carries the list's
    first items; one whose list never follows is skipped."""
    lines = [p.strip() for p in plain(text).split("\n") if p.strip()]
    para = ""
    for i, p in enumerate(lines):
        # a paragraph that only says how the answer was inferred is no lead
        if _LIST.match(p) or methods_only(p):
            continue
        if p.rstrip("*_ ").endswith(":"):  # "**Requirements:**" announces a list too
            items = []
            for q in lines[i + 1 :]:
                if not _LIST.match(q):
                    break
                items.append(_BOLD.sub(r"\1", _LIST.sub("", q)).rstrip("."))
            if not items:  # an intro whose list never follows is no lead: never end on ':'
                continue
            p = f"{p} {_join_items(items)}."
        if keep is None or keep(p):
            para = p
            break
    if len(para) <= limit:
        return para
    cut = para[:limit]
    end = max(cut.rfind(". "), cut.rfind("? "), cut.rfind("! "))
    return cut[: end + 1] if end > 80 else cut.rstrip() + "…"


_CARVED = re.compile(r"'?\.director-cast-\d+\.dir$")


def _name(path: str) -> str:
    """A member's display name: its last path part, readable (never a record path, never the
    tool's own name for a movie it carved out of a program — that is the program's name)."""
    p = readable_text(str(path or "")).rstrip("/")
    return _CARVED.sub("", p.rsplit("/", 1)[-1].rsplit("::", 1)[-1] or p)


# ---------------------------------------------------------------------------
# Section 1 — what the work is
# ---------------------------------------------------------------------------


def _source_words(source: str, member: str = "") -> tuple[str, str]:
    """A clue's source in plain words + how much to trust it."""
    s = str(source).lower()
    where = f" ({_name(member)})" if member else ""
    base = str(member).replace("\\", "/").rsplit("/", 1)[-1].lower()
    if s.startswith("metadata") and base in ("manifest.json", "install.rdf"):
        # a browser extension's own manifest: the work names itself and its makers
        return f"the work's own manifest{where}", "high"
    if s.startswith("metadata") and not any(
        k in s for k in ("plist", "cfbundle", "nshumanreadable", "getinfo")
    ):
        # a file's embedded metadata (an image's EXIF / XMP, a document's author field): who
        # took the photo or wrote the file, not by itself who made the work
        return f"embedded file metadata{where}", "low"
    if "volume name" in s:
        return "the name of the disc", "medium"
    if s.startswith("page text"):
        return f"text on a page of the work{where}", "medium"
    if s.startswith("page source comment"):
        return f"a comment in a page's source{where}", "low"
    if "document" in s:
        return f"documentation shipped on the disc{where}", "high"
    if "text member" in s or "credits" in s:
        return f"credits inside the program{where}", "high"
    if any(k in s for k in ("get info", "infoplist", "cfbundle", "copyright", "vers")):
        return f"the program's own information text{where}", "medium"
    if s.startswith("metadata"):
        return f"embedded file metadata{where}", "low"
    return f"the files on the disc{where}", "low"


def _clues(kb: IntakeReport) -> dict[str, Any]:
    f = next((f for f in kb.findings if f.kind == "identity-clues"), None)
    return f.detail if f is not None and isinstance(f.detail, dict) else {}


def _researcher_input(kb: IntakeReport) -> dict[str, str]:
    """Title / artist / year the researcher gave at upload (a bare upload-file label is no title)."""
    stem = PurePosixPath(kb.source.filename).stem.lower() if kb.source else ""
    out: dict[str, str] = {}
    for f in kb.findings:
        if f.authority is not Authority.HUMAN or not isinstance(f.detail, dict):
            continue
        for key in ("title", "artist", "year"):
            val = str(f.detail.get(key) or "").strip()
            if val and not (key == "title" and val.lower() == stem):
                out.setdefault(key, val)
    return out


#: Candidate priority: the researcher, then the disc by source trust, then external catalogues.
_PRIORITY = {"researcher": 0, "manifest": 0.5, "high": 1, "medium": 2, "external": 3, "low": 4}
_MAKER_ROLE = re.compile(r"\bby\b|concept|artist|author|creat|made", re.I)
_PUBLISHER_ROLE = re.compile(r"publish|edition|uitgave|verlag|éditeur|editeur|commission", re.I)


_NO_HOLDER = re.compile(r"©|\(c\)|\bcopyright\b|℗|\ball rights reserved\b", re.I)
#: A legal entity's name: a © line of a company in a page's source comment or in a file format's
#: metadata is the vendor of a library / runtime / authoring tool the copy carries (a forked ad
#: blocker's upstream, a PostScript font's maker), not who made the work.
_COMPANY = re.compile(
    r"\b(?:GmbH|AG|Inc|Incorporated|Ltd|Limited|LLC|Corp|Corporation|S\.A|B\.V|Co)\b\.?",
    re.I,
)
#: A © line that OPENS with a program version (``7.0r198, © …``): a program's version resource.
_VERSIONED = re.compile(r"^\s*(?:v|version\s*)?\d+\.\d+(?:\.\d+|r\d+)?\b", re.I)
#: Metadata keys that hold keywords, never a title (a page's ``dc:subject``, an image's
#: ``XMP:Subject``: "Amsterdam, berlin, google hack, …").
_KEYWORD_SOURCE = re.compile(r"subject|keyword", re.I)


def _colophon(d: dict[str, Any]) -> str:
    """The member that carries the most credit / publisher / copyright lines — the work's credits
    page — or ``""``. Its lines outrank the same kind of line elsewhere on the disc (a quoted
    book's publisher, a speaker's copyright)."""
    count: Counter[str] = Counter()
    for key in ("credits", "publishers", "copyrights"):
        for c in d.get(key) or []:
            if isinstance(c, dict) and c.get("member"):
                count[str(c["member"])] += 1
    top = count.most_common(1)
    return top[0][0] if top and top[0][1] >= 2 else ""


#: A role that already holds a name ("translation published by Penguin"): the value after it is
#: the rest of that name split at a line break ("Books"), not a publisher of its own.
_NAME_IN_ROLE = re.compile(r"\b(?:by|from)\s+[A-Z][\w&.'-]*\s*$")


def _work_publishers(found: list[dict[str, Any]], colophon: str) -> list[dict[str, Any]]:
    """The publisher lines that speak for the work: with a credits page, only its own lines — a
    "published by" inside the content is a quoted book's publisher (2026-10-13: a speaker's book
    by Kyoto Shoin, a Penguin translation listed as the CD-ROM's publishers). A one-word value whose
    role already ends in a name is a fragment of that name and never a publisher."""
    out = [
        c
        for c in found
        if not (len(str(c["value"]).split()) == 1 and _NAME_IN_ROLE.search(str(c.get("role"))))
    ]
    if colophon and any(c.get("member") == colophon for c in out):
        out = [c for c in out if c.get("member") == colophon]
    return out


def _own_manifest(kb: IntakeReport, d: dict[str, Any]) -> tuple[str, dict[str, str]]:
    """``(the work's own manifest member, {manifest member: the name it declares})``.

    A forked browser extension ships its upstream's manifests beside its own (one per platform
    build), each naming the upstream program and its author. With more than one manifest the work's
    own is the one whose name shares a word with what the work was delivered as, else the
    shallowest; ``""`` when there is at most one manifest (nothing to rank)."""
    names: dict[str, str] = {}
    for c in d.get("titles") or []:
        member = str(c.get("member") or "") if isinstance(c, dict) else ""
        where = _source_words(str(c.get("source", "")), member)[0] if member else ""
        if where.startswith("the work's own manifest"):
            names.setdefault(member, str(c.get("value") or ""))
    if len(names) < 2:
        return "", names
    delivered = clue_tokens(PurePosixPath(kb.source.filename).stem if kb.source else "")
    own = min(names, key=lambda m: (not clue_tokens(names[m]) & delivered, m.count("/"), m))
    return own, names


def _identity_rows(kb: IntakeReport) -> dict[str, list[tuple[str, str, str]]]:
    """Per field, up to four ``(value, source in words, confidence)``, most trusted first.

    Within one trust level, lines from the credits page come first, and a title that other title
    candidates contain ("X" inside "Welcome to X") is the core they agree on. Registered-owner /
    licensee strings of the authoring software and software version strings are never offered:
    they name who owned a software copy, not who made or published the work."""
    cands: list[tuple[str, float, str, str, str]] = []  # (field, priority, value, source, conf)
    d = _clues(kb)
    colophon = _colophon(d)
    own_manifest, manifest_names = _own_manifest(kb, d)

    def add(
        field: str,
        value: object,
        source: str,
        conf: str,
        prio: str | None = None,
        member: object = None,
    ) -> None:
        v = " ".join(readable_text(str(value)).split()).strip(" .,;")
        if field in ("maker", "publisher"):
            v = identity_value(v)  # the name only: no contact remnant, link or date fragment
        if v:
            bonus = 0.3 if colophon and member == colophon else 0.0
            cands.append((field, _PRIORITY[prio or conf] - bonus, v, source, conf))

    for key, val in _researcher_input(kb).items():
        field = {"artist": "maker"}.get(key, key)
        add(field, val, "given by the researcher at upload", "high", "researcher")

    def items(key: str) -> list[dict[str, Any]]:
        return [c for c in d.get(key) or [] if isinstance(c, dict) and c.get("value")]

    def clue(field: str, c: dict[str, Any], value: object = None, prefix: str = "") -> None:
        member = str(c.get("member", ""))
        where, conf = _source_words(str(c.get("source", "")), member)
        # the work's own manifest outranks the documentation shipped beside it; a manifest that
        # names another program (a forked upstream's, bundled beside the work's) does not
        prio = "manifest" if where.startswith("the work's own manifest") else None
        if prio and own_manifest and member != own_manifest:
            other = manifest_names.get(member)
            if other is not None and other.casefold() != manifest_names[own_manifest].casefold():
                where, conf, prio = f"a bundled program's manifest ({_name(member)})", "low", None
        add(field, value or c["value"], prefix + where, conf, prio, member=c.get("member"))

    titles = [c for c in items("titles") if not _KEYWORD_SOURCE.search(str(c.get("source")))]
    for c in titles:
        clue("title", c)
    # a role naming the maker of the whole work ranks first among the credits
    credits = sorted(items("credits"), key=lambda c: not _MAKER_ROLE.search(str(c.get("role"))))
    publishers = [c for c in credits if _PUBLISHER_ROLE.search(str(c.get("role") or ""))]
    for c in credits:
        role = str(c.get("role") or "").strip()
        if c not in publishers:
            clue("maker", c, f"{c['value']} ({role})" if role else None)
    for c in _work_publishers([*publishers, *items("publishers")], colophon):
        clue("publisher", c)
    for c in items("copyrights"):
        holder = identity_value(str(c.get("holder") or "")).strip(" ,")
        if _COMPANY.search(holder or str(c["value"])) and (
            _VERSIONED.search(str(c["value"]))
            or _source_words(str(c.get("source", "")), str(c.get("member", "")))[1].startswith(
                "low"
            )
        ):
            # a vendor's © in a code comment / format metadata, or a program's version line
            # ("7.0r198, © <Vendor>, Inc"): the tool's maker, neither the work's maker nor its year
            continue
        yrs = ", ".join(map(str, c.get("years") or []))
        tidy = holder and not re.search(r"\s,|,\s*,", holder) and len(holder) < len(str(c["value"]))
        # a © line naming no one ("copyright 2001-2025") gives a year, not a maker
        if any(ch.isalpha() for ch in _NO_HOLDER.sub(" ", holder or str(c["value"]))):
            clue("maker", c, f"{holder} (© {yrs})" if tidy and yrs else None, "copyright line in ")
        if not colophon or c.get("member") == colophon:  # a quoted book's year is not the work's
            for y in c.get("years") or []:
                clue("year", c, y, "copyright line in ")
    for c in items("names"):
        clue("maker", c)
    years = as_dict(d.get("years"))
    for year, srcs in sorted(
        years.items(), key=lambda kv: -sum(v for v in kv[1].values() if isinstance(v, int))
    )[:1]:  # the year most sources name; the rest are often third-party (a font, a library)
        kinds = sorted({_year_source(str(s)) for s in (srcs or {})})
        add("year", year, "named in " + ", ".join(kinds), "medium")
    for f in relevant_identity_research(kb):
        if isinstance(f.detail, dict):
            dd = f.detail
            where = (
                f"external catalogue {dd.get('source')}: {dd.get('url')} "
                f"(retrieved {dd.get('retrieved')})"
            )
            conf = "low: a catalogue match, to be confirmed"
            if dd.get("title"):
                add("title", dd["title"], where, conf, "external")
            if creator := clean_creator(dd.get("creator")):
                add("maker", creator, where, conf, "external")
            if dd.get("year"):  # the record's own date — never the era the lookup asked near
                add("year", dd["year"], where, conf, "external")
    # the core several title candidates agree on outranks each of them
    for i, (field, prio, v, source, conf) in enumerate(cands):
        if field == "title" and prio <= _PRIORITY["medium"]:
            outer = [
                c[1] for c in cands if c[0] == "title" and c[2] != v and v.lower() in c[2].lower()
            ]
            if outer:  # never above what the researcher gave (priority 0)
                cands[i] = (field, max(min([prio, *outer]) - 0.5, 0.5), v, source, conf)
    rows: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
    seen: set[tuple[str, str]] = set()
    for field, _p, v, source, conf in sorted(cands, key=lambda c: c[1]):
        dkey = (field, re.sub(r"\s*\(.*\)$", "", v).lower())
        if dkey not in seen and len(rows[field]) < 4:
            seen.add(dkey)
            rows[field].append((v, source, conf))
    return rows


def _year_source(s: str) -> str:
    low = s.lower()
    if "volume created" in low or "volume modified" in low:
        return "the disc's creation date"
    if "catalog" in low or "file date" in low:
        return "the files' creation dates"
    if "©" in s or "copyright" in low:
        return "copyright lines"
    if "credit line" in low:
        return "a credits line"
    return "the files on the disc"


_FIELDS = (
    ("title", "Title"),
    ("maker", "Artist / maker"),
    ("year", "Year"),
    ("publisher", "Publisher / edition"),
)


def _identity_html(kb: IntakeReport, gloss: _Glossary) -> str:
    rows = _identity_rows(kb)
    body = []
    for key, label in _FIELDS:
        vals = rows.get(key) or []
        if not vals:
            body.append(f'<tr><th>{label}</th><td colspan="3" class="muted">unknown</td></tr>')
            continue
        for i, (v, src, conf) in enumerate(vals):
            head = f'<th rowspan="{len(vals)}">{label}</th>' if i == 0 else ""
            body.append(
                f"<tr>{head}<td>{html.escape(v)}</td><td>{html.escape(src)}</td>"
                f"<td>{html.escape(conf)}</td></tr>"
            )
    out = [
        "<h2>1. What the work is</h2>",
        '<p class="help">Each line is something the disc, a catalogue or the researcher states, '
        "with where it comes from and how much weight it carries. The disc can name several "
        "people and companies; the list shows what it says, not a verdict on who made the work.</p>",
        '<table class="identity"><colgroup><col style="width:14%"><col style="width:34%">'
        '<col style="width:32%"><col style="width:20%"></colgroup><thead><tr><th></th>'
        "<th>value</th><th>source</th><th>confidence</th></tr></thead><tbody>"
        + "".join(body)
        + "</tbody></table>",
    ]
    inv = kb.investigation
    if inv is not None and inv.what_it_is:
        out.append(
            "<p><b>The analysis reads it as:</b> "
            + _inline_md(gloss(plain(inv.what_it_is)))
            + ' <span class="muted">(a summary written by the analysis; check it against the '
            "sources above)</span></p>"
        )
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Page 1 — the four answers
# ---------------------------------------------------------------------------

_ANSWER_TITLES = (
    "What the work does",
    "How it starts and runs",
    "What it needs to run",
    "Does it need the internet?",
)


def _status_words(a: Any) -> str:
    st = str(getattr(a.status, "value", a.status))
    if st == AnswerStatus.EVIDENCED.value:
        return "backed by evidence from the disc"
    if st == AnswerStatus.ASSUMED.value:
        assumption = plain(a.assumption)
        hedge = _SELF_HEDGE.search(assumption)  # the model on its own inference, not the work
        return "an assumption" + (f": {assumption}" if assumption and not hedge else "")
    return "open"


def _answers(kb: IntakeReport) -> list[Any]:
    """The synthesis answers as the report shows them: a record written before the synthesis guards
    loses the lines that have the work fetch its own bundled files from the network, and a software
    version or a pairing the evidence does not carry is marked as not in the files."""
    # a record written before the pipeline aligned the answers to their questions
    doc = align_answers(kb.synthesis) if kb.synthesis is not None and kb.synthesis.answers else None
    answers = list(doc.answers) if doc is not None else []
    if not answers:
        return answers
    try:
        runbook = build_runbook(kb)
    except Exception:  # the plan is one evidence source among several
        runbook = None
    evidence = claim_evidence(kb, report_fact_table(kb, runbook))
    fetched = _network_use(kb).fetched if copy_members(kb) else None
    net = synthesis_network_answer(doc) if doc is not None else None
    replaced = kb.synthesis is not None and any(
        c.topic == "network" and c.believed == NET_REPLACED for c in kb.synthesis.contradictions
    )
    out = []
    use = _network_use(kb)
    for a in answers:
        text = drop_local_fetch_claims(a.answer, fetched) if fetched is not None else a.answer
        if a is not net:  # a record written before the label guard
            text = drop_label_sentences(text)
        if a is net and (replaced or network_wording_fault(text, kb, use)):
            # the stored answer is the guard's deterministic line: re-derived from the record
            text = summary_network_line(kb)
        elif a is net and fetched:  # a record written before the fetch-kind guard
            text = bind_fetch_kind(kb, fetched, text)
        out.append(a.model_copy(update={"answer": mark_unsupported_claims(text, evidence)[0]}))
    return out


def start_sentence(kb: IntakeReport) -> str:
    """How the work starts, from the record alone: the start file, what it runs with, and which
    scripts a web server runs — the lead when the written answer does not state it."""
    ep = kb.entry_point
    if ep is None:
        return ""
    kind = f" ({ep.kind.replace('-', ' ')})" if getattr(ep, "kind", "") else ""
    out = f"It starts from {_name(ep.path)}{kind}"
    software = _software(kb, list(kb.layers.guest.runtime))
    out += f" and runs with {software}." if software else "."
    servers = server_scripts(kb, copy_members(kb))
    if servers:
        names = ", ".join(sorted(servers))
        out += f" {names} {'runs' if len(servers) == 1 else 'run'} on a web server, not in the browser."
    return out


def brief_html(kb: IntakeReport) -> str:
    """The researcher report's first page on its own — the revival answers (what the work does, how
    it starts and runs, what it needs, whether it needs the internet) — for the web result page."""
    return _brief_html(kb, _Glossary())


def _brief_html(kb: IntakeReport, gloss: _Glossary) -> str:
    answers = _answers(kb)
    if not answers:
        return (
            '<section class="brief"><p class="muted">The analysis did not write its summary '
            "answers for this work; the sections below are assembled from the files alone.</p>"
            "</section>"
        )
    out = ['<section class="brief"><h2>The work in brief</h2>']
    use = _network_use(kb)
    for title, a in zip(_ANSWER_TITLES, answers, strict=False):
        # the start answer leads with a paragraph that states the start, never one that only
        # names its sources or the files' roles
        keep = (lambda p: states_start(p, kb)) if title == _ANSWER_TITLES[1] else None
        lead = _first_paragraph(a.answer, keep=keep) if a.answer else ""
        status = _status_words(a)
        if title == _ANSWER_TITLES[1] and a.answer and not lead and (fixed := start_sentence(kb)):
            # the written answer never states the start (a list, or only how it was inferred)
            lead, status = fixed, "read from the files"
        if title == _ANSWER_TITLES[3] and network_answer_conflict(a.answer, use):
            # a record written before the synthesis guard: the classification read from the
            # work's code stands, not the written answer that contradicts it
            lead, status = summary_network_line(kb), "read from the work's code"
        if not lead and a.answer and title != _ANSWER_TITLES[1]:
            lead = _list_lead(a.answer)  # an all-list answer is answered, not "Not known yet"
        if not lead and a.researcher_question:
            lead = "Not known yet. " + plain(a.researcher_question)
        out.append(
            f"<h3>{title}</h3><p>{_inline_md(gloss(lead or 'Not known yet.'))} "
            f'<span class="muted">({html.escape(status)})</span></p>'
        )
    out.append("</section>")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Section 2 — how it starts and how it runs
# ---------------------------------------------------------------------------

_AUTHORITY_WORDS = {
    Authority.DETERMINISTIC: "read directly from the disc's structure",
    Authority.HUMAN: "stated by the researcher",
    Authority.PUBLISHER: "named in the documentation shipped on the disc",
    Authority.LLM_FALLBACK: "the analysis' best reading; the disc does not record it",
}


def _docs(kb: IntakeReport) -> list[dict[str, Any]]:
    return [
        f.detail
        for f in kb.findings
        if f.kind == "authored-documentation"
        and isinstance(f.detail, dict)
        and f.detail.get("path")
    ]


def _doc_hints(
    kb: IntakeReport, key: str, kinds: Iterable[str] = (), *, stated: bool = False
) -> list[tuple[str, str]]:
    """(sentence, document name) for the shipped-documentation hints of ``key``, deduplicated;
    ``stated``: only sentences that state a requirement (not prose that merely names a thing)."""
    want = set(kinds)
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for d in _docs(kb):
        for h in d.get(key) or []:
            if not isinstance(h, dict) or not h.get("sentence"):
                continue
            if want and not want & set(h.get("kinds") or []):
                continue
            if stated and not h.get("requirement"):
                continue
            s = " ".join(str(h["sentence"]).split())
            if s.lower() not in seen:
                seen.add(s.lower())
                out.append((s, _name(str(d.get("path")))))
    return out


def _entry_candidates(kb: IntakeReport) -> list[str]:
    f = next((f for f in kb.findings if f.kind == "entry-candidates"), None)
    apps = (f.detail or {}).get("applications") if f is not None else None
    names: list[str] = []
    groups: set[object] = set()
    for a in apps if isinstance(apps, list) else []:
        if isinstance(a, dict) and a.get("content_group") not in groups:
            groups.add(a.get("content_group"))
            names.append(_name(str(a.get("hfs_name") or a.get("path") or "")))
    return names


def _components(kb: IntakeReport) -> list[tuple[str, str, bool]]:
    """(name, what it does, confirmed) for the analysis' map of the work's main parts."""
    inv = kb.investigation
    out: list[tuple[str, str, bool]] = []
    for c in inv.components if inv is not None else []:
        role = str(c.role or "")
        confirmed = "unverified" not in role.lower()
        role = re.sub(r"(?i)^unverified[^—-]*[—-]\s*", "", role).replace("_", " ").strip()
        what = plain(c.summary) or role
        out.append((_name(c.name), what, confirmed))
    return out


def _finder_volume(kb: IntakeReport) -> dict[str, Any] | None:
    return next(
        (
            f.detail
            for f in kb.findings
            if f.kind == "finder-layout"
            and isinstance(f.detail, dict)
            and f.detail.get("scope") == "volume"
        ),
        None,
    )


def _start_html(kb: IntakeReport, gloss: _Glossary) -> str:
    out = ["<h2>2. How it starts and how it runs</h2>"]
    answers = _answers(kb)
    if len(answers) > 1 and answers[1].answer:
        out.append(prose(answers[1].answer, gloss))
    ep = kb.entry_point
    if ep is not None:
        how = _AUTHORITY_WORDS.get(ep.authority, "")
        out.append(
            f"<p><b>Program that starts the work:</b> {html.escape(_name(ep.path))} "
            f'<span class="muted">({html.escape(how)})</span></p>'
        )
    else:
        out.append("<p><b>Program that starts the work:</b> not found.</p>")
    launch = _doc_hints(kb, "launch")
    if launch:
        out.append(
            "<p><b>What the shipped documentation says about starting it:</b></p><ul>"
            + "".join(
                f'<li>&ldquo;{html.escape(s)}&rdquo; <span class="muted">({html.escape(doc)})'
                "</span></li>"
                for s, doc in launch[:5]
            )
            + "</ul>"
        )
    cands = _entry_candidates(kb)
    if len(cands) > 1:
        shown = ", ".join(html.escape(c) for c in cands[:8])
        more = f" and {len(cands) - 8} more" if len(cands) > 8 else ""
        out.append(
            f"<p>The disc carries {len(cands)} different programs ({shown}{more}). Nothing on the "
            "disc records which one was meant to be opened first.</p>"
        )
    vol = _finder_volume(kb)
    if vol:
        ci = as_dict(vol.get("custom_icons"))
        # the carrier tag decides the wording: Finder data from AppleDouble sidecars in an
        # archive is no disc, and no rewrite after the glossary can be trusted to catch it
        opened = (
            "When the disc is inserted, the Finder shows"
            if finder_on_disc(kb)
            else "Opened in the Finder, the copy shows"
        )
        sentence = gloss(
            f"{opened} {vol.get('visible_items')} items in {vol.get('folders')} folders"
        )
        if ci.get("dominate"):
            sentence += (
                f"; {ci.get('items')} of them carry custom icons in {ci.get('designs')} designs, "
                "and their positions on the desktop and in the folder windows are stored on the "
                "disc, so the arrangement of icons is part of what a visitor sees"
            )
        out.append(f"<p>{html.escape(sentence)}.</p>")
    comps = _components(kb)
    if comps:
        out.append(
            "<p><b>Main parts, as the analysis reads them:</b></p><ul>"
            + "".join(
                f"<li><b>{html.escape(n)}</b> &mdash; {_inline_md(gloss(w))}"
                + ("" if ok else ' <span class="muted">(not confirmed by the files)</span>')
                + "</li>"
                for n, w, ok in comps[:12]
            )
            + "</ul>"
        )
    return "\n".join(out)


def _overview_dot(kb: IntakeReport) -> str | None:
    """How the work starts -> its main parts: one simple picture (<= 12 boxes), or None.

    Arrows are the connections the analysis recorded between the parts (the start program's own
    connections leave the start box); a part nothing is recorded to lead to hangs off the start box
    on a dotted line — part of the work, its connection unknown."""
    inv = kb.investigation
    ep = kb.entry_point
    if ep is None or inv is None or not inv.components:
        return None
    start = _name(ep.path)
    comps = inv.components[:11]
    names = [_name(c.name) for c in comps]
    is_start = [n.lower().startswith(start.lower()) for n in names]

    def target(conn: str) -> int | None:
        low = _name(conn).lower()
        for j, n in enumerate(names):
            nl = n.lower()
            if len(low) >= 3 and (low == nl or low in nl or (len(nl) >= 3 and nl in low)):
                return j
        return None

    edges: set[tuple[str, str]] = set()
    for i, c in enumerate(comps):
        src = "start" if is_start[i] else f"c{i}"
        for conn in c.connections:
            j = target(str(conn))
            if j is not None and j != i and not is_start[j]:
                edges.add((src, f"c{j}"))

    def q(s: str) -> str:
        return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'

    def wrap(s: str, width: int = 26) -> str:
        words, out, cur = s.split(), [], ""
        for w in words:
            if cur and len(cur) + len(w) + 1 > width:
                out.append(cur)
                cur = w
            else:
                cur = f"{cur} {w}".strip()
        out.append(cur)
        return "\\n".join(out[:3])

    lines = [
        "digraph overview {",
        '  graph [rankdir=LR, bgcolor="white", nodesep=0.25, ranksep=0.6];',
        '  node [shape=box, style="rounded,filled", fillcolor="#f4f1ea", color="#8a7a55", '
        'fontname="DejaVu Sans", fontsize=10];',
        '  edge [color="#8a7a55"];',
        f'  start [label={q("Start: " + start)}, fillcolor="#e3ecf7", color="#2a5db0"];',
    ]
    reached = {dst for _s, dst in edges}
    for i, c in enumerate(comps):
        if is_start[i]:
            continue
        confirmed = "unverified" not in str(c.role).lower()
        style = "" if confirmed else ', style="rounded,dashed"'
        lines.append(f"  c{i} [label={q(wrap(names[i]))}{style}];")
        if f"c{i}" not in reached:
            lines.append(f'  start -> c{i} [style=dotted, color="#b8ad94", arrowhead=none];')
    lines += [f"  {a} -> {b};" for a, b in sorted(edges)]
    lines.append("}")
    return "\n".join(lines)


def _figure_html(kb: IntakeReport) -> str:
    dot = _overview_dot(kb)
    svg = render_dot_svg(dot, timeout=30.0, responsive=False) if dot else None
    if not svg:
        return ""
    return (
        '<figure class="overview"><div class="fig">' + svg + "</div><figcaption>Figure 1. How "
        "the work starts and its main parts, as the analysis reads them. An arrow is a "
        "connection the analysis recorded; a dotted line joins a part whose connection is not "
        "recorded; a dashed box is not confirmed by the files.</figcaption></figure>"
    )


# ---------------------------------------------------------------------------
# Section 3 — what is on the disc
# ---------------------------------------------------------------------------

_MAC_TYPES = {
    "APPL": "programs",
    "TEXT": "texts",
    "ttro": "texts",
    "PICT": "images",
    "GIFf": "images",
    "JPEG": "images",
    "PNGf": "images",
    "TIFF": "images",
    "MooV": "movies",
    "AIFF": "sounds",
    "AIFC": "sounds",
    "sfil": "sounds",
    "Stak": "HyperStudio stacks",
    "STAK": "HyperCard stacks",
}
_MAGIKA_GROUPS = {"text": "texts", "document": "texts", "image": "images", "executable": "programs"}
#: Content labels whose group misnames them for a reader: magika groups a Flash movie with the
#: executables, but nobody starts a .swf — a player or the page plays it.
_MAGIKA_LABELS = {"swf": "Flash movies"}
_ICON_LABELS = {"icns", "ico"}


def _member_key(path: str, kb: IntakeReport) -> str:
    """One key per member whatever form a tool wrote its path in (record-absolute or relative)."""
    p = re.sub(r"^.*?/jobs/[^/]+/", "", str(path))
    head = f"{kb.source.filename}.unpacked/" if kb.source else ""
    return p[len(head) :] if head and p.startswith(head) else p


def _dur(seconds: float) -> str:
    s = round(seconds)
    if s < 60:
        return f"{s} s"
    h, rest = divmod(s, 3600)
    return f"{h} h {rest // 60} min" if h else f"{rest // 60} min {rest % 60} s"


def inventory(kb: IntakeReport) -> list[tuple[str, int, str]]:
    """(kind, count, note) of the disc's content — counts and durations, never file lists.

    Movies and sounds come from the measured media tracks (with their total duration), the rest
    from the classic-Mac file types and the content identification of every file; files inside
    collapsed system-software folders and the tool's own carved copies are not counted."""
    opaque = [_member_key(o.root, kb) for o in kb.opaque_subtrees if o.opaque]
    kinds: dict[str, set[str]] = defaultdict(set)
    dur: dict[str, float] = defaultdict(float)
    video: dict[str, float] = {}
    audio: dict[str, float] = {}
    files: set[str] = set()

    def skip(key: str) -> bool:
        name = key.rsplit("/", 1)[-1]
        return (
            not key
            or name.startswith("._")
            or ".director-cast-" in key
            or any(key == o or key.startswith(o.rstrip("/") + "/") for o in opaque)
        )

    def seconds(v: object) -> float:
        try:
            return max(0.0, float(str(v)))
        except ValueError:
            return 0.0

    for f in kb.findings:
        if not f.target_path:
            continue
        key = _member_key(f.target_path, kb)
        if skip(key):
            continue
        d = f.detail if isinstance(f.detail, dict) else {}
        tool = str(f.source_tool or "")
        if tool.startswith("magika"):
            files.add(key)
            label = str(d.get("label") or "")
            group = _MAGIKA_LABELS.get(label) or _MAGIKA_GROUPS.get(str(d.get("group") or ""))
            if group and label not in _ICON_LABELS:
                kinds[group].add(key)
        elif f.kind == "format" and d.get("type_code"):
            code = str(d["type_code"])
            kind = _MAC_TYPES.get(code) or ("Director movies" if code[:2] in ("MV", "M!") else "")
            if kind:
                kinds[kind].add(key)
        elif f.kind == "media":
            track = str(d.get("track_type") or "").lower()  # MediaInfo "Video", ffprobe "video"
            if track == "video":
                video[key] = max(video.get(key, 0.0), seconds(d.get("duration")))
            elif track == "audio" or d.get("container") == "snd resource":
                audio[key] = max(
                    audio.get(key, 0.0), seconds(d.get("duration") or d.get("duration_s"))
                )
    for key, s in video.items():
        kinds["movies"].add(key)
        dur["movies"] += s
    for key, s in audio.items():
        if key not in video:
            kinds["sounds"].add(key)
            dur["sounds"] += s
    for key in kinds["movies"] | kinds["sounds"]:
        kinds["images"].discard(key)
    order = (
        "texts",
        "images",
        "movies",
        "sounds",
        "programs",
        "Flash movies",
        "Director movies",
        "HyperStudio stacks",
        "HyperCard stacks",
    )
    out: list[tuple[str, int, str]] = []
    for k in order:
        n = len(kinds.get(k) or ())
        if not n:
            continue
        note = f"total running time about {_dur(dur[k])}" if dur.get(k, 0) >= 1 else ""
        out.append((k, n, note))
    if files:
        out.insert(0, ("files in total", len(files), ""))
    return out


_INVENTORY_HELP = {
    "Director movies": "Director files: the scenes and screens of the work",
    "programs": "programs that can be started",
}


def _inventory_html(kb: IntakeReport, gloss: _Glossary) -> str:
    rows = inventory(kb)
    out = ["<h2>3. What is on the disc</h2>"]
    if not rows:
        out.append('<p class="muted">The content of the disc could not be counted.</p>')
        return "\n".join(out)
    out.append(
        '<p class="help">Counted from the files themselves; one file can count in more than one '
        "row.</p>"
    )
    out.append(
        "<table><thead><tr><th>what</th><th>how many</th><th>note</th></tr></thead><tbody>"
        + "".join(
            f"<tr><td>{html.escape(gloss(_INVENTORY_HELP.get(k, k)))}</td><td>{n}</td>"
            f"<td>{html.escape(note)}</td></tr>"
            for k, n, note in rows
        )
        + "</tbody></table>"
    )
    docs = _docs(kb)
    if docs:
        out.append(
            "<p>Documentation shipped with the work: "
            + ", ".join(html.escape(_name(str(d.get("path")))) for d in docs[:8])
            + ".</p>"
        )
    collapsed = [o for o in kb.opaque_subtrees if o.opaque]
    if collapsed:
        out.append(
            '<p class="muted">Not counted: '
            + "; ".join(
                f"{html.escape(_name(o.label or o.root))} ({o.member_count} files of bundled "
                "system or player software)"
                for o in collapsed[:4]
            )
            + ".</p>"
        )
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Section 4 — what it needs to run
# ---------------------------------------------------------------------------

_ARCH_WORDS = {
    "68k": "68k",
    "m68k": "68k",
    "ppc": "PowerPC",
    "powerpc": "PowerPC",
    "x86": "Intel x86 (32-bit)",
    "i386": "Intel x86 (32-bit)",
    "x86_64": "Intel x86 (64-bit)",
    "amd64": "Intel x86 (64-bit)",
    "arm64": "ARM (64-bit)",
}
_OS_WORDS = ("mac os", "windows", "linux", "dos", "system 7", "macos", "unix", "amiga")


def _hosts(hosts: list[str], cap: int = 4) -> str:
    more = f" and {len(hosts) - cap} more" if len(hosts) > cap else ""
    return ", ".join(hosts[:cap]) + more


def _network_use(kb: IntakeReport) -> NetworkUse:
    """The record's network-use verdict (``layers.network.network_use``; derived on the spot for a
    record written before it existed)."""
    net = kb.layers.network
    return net.network_use if "network_use" in net.model_fields_set else classify_network_use(kb)


def network_line(kb: IntakeReport) -> str:
    """Whether the work uses the internet, in one sentence, from the record's network-use verdict:
    fetches -> it loads data; opens -> it only links out; mentions-only / none -> it does not. A
    local server / loopback address is said apart: the machine itself, not the internet."""
    use = _network_use(kb)
    line = _internet_line(use, kb)
    if use.local:
        line += f"; it also talks to the machine it runs on ({_hosts(use.local)}), not the internet"
    return line


def _internet_line(use: NetworkUse, kb: IntakeReport) -> str:
    if use.verdict == "fetches":
        what = "; it ".join(
            c
            for c in (
                fetch_clause(kb, use.fetched, cap=4) if use.fetched else "",
                computed_clause(use),
            )
            if c
        )
        line = f"uses the internet (it {what})"
        if use.opened:
            line += f"; also links out to web pages ({_hosts(use.opened)})"
        return line
    if use.verdict == "opens" and not use.opened:
        return f"uses the internet (it {computed_clause(use)})"
    if use.verdict == "opens":
        return (
            f"links out to web pages ({_hosts(use.opened)}); it loads nothing from the internet "
            "by itself"
        )
    if use.verdict == "mentions-only" and use.mentioned:
        return (
            "does not use the internet (web addresses only appear in its text or documents: "
            f"{_hosts(use.mentioned)})"
        )
    return "does not use the internet"


#: Host-requirement property -> its row label in section 4.
_REQ_LABEL = {
    "resolution": "Screen size",
    "colour depth": "Colour depth",
    "memory": "Memory",
    "ram": "Memory",
    "os": "Operating system",
    "software": "Software it uses",
    "volume name": "Disc name to keep",
}
_REQ_SOURCE = (
    (
        re.compile(r"^Director movie config[^:]*:\s*(.+)$", re.I),
        r"settings stored in the Director files (\1)",
    ),
    (
        re.compile(r"^HyperStudio card size:\s*(.+)$", re.I),
        r"card size stored in the HyperStudio stacks (\1)",
    ),
    (re.compile(r"^stored Finder layout.*$", re.I), "icon positions stored on the disc"),
    (
        re.compile(r"^SIZE resource:\s*([^:;]+):.*$", re.I),
        r"memory setting stored in the program (\1)",
    ),
    (re.compile(r"^shipped documentation\s+(.+)$", re.I), "shipped documentation"),
    (
        re.compile(r"^(\d+) member\(s\) reference absolute paths.*$", re.I),
        r"\1 files refer to their companions through the disc's name",
    ),
)


def _requirement_source(source: str) -> str:
    """A host requirement's source in reader words (the record's wording names readers/resources)."""
    src = source.split(";", 1)[0].strip()
    for rx, repl in _REQ_SOURCE:
        m = rx.match(src)
        if m:
            words = m.expand(repl)
            if words == "shipped documentation":
                words += f" ({_name(m.group(1))})"
            return plain(words)
    return plain(src)


def _requirement_rows(kb: IntakeReport) -> list[tuple[str, str, str]]:
    """Section-4 rows from the machine settings the work's own files declare (``host.requirements``),
    each with its source; documentation sentences quoted."""
    rows = []
    # a record written before the requirement-statement rule carries documentation prose that only
    # names a software ("a Java applet shows up as a monkey"): the work's subject, not a need
    prose = {
        " ".join(str(h.get("sentence") or "").split()).lower()[:240]
        for d in _docs(kb)
        for h in d.get("requirements") or []
        if isinstance(h, dict)
        and not h.get("requirement")
        and not _PACKAGE_VERSION_RE.search(str(h.get("sentence")))
    }
    for r in kb.layers.host.requirements:
        if r.property == "software" and r.value.lower() in prose:
            continue
        label = _REQ_LABEL.get(r.property.lower(), r.property.capitalize())
        quoted = r.source.lower().startswith("shipped documentation")
        value = f"“{r.value}”" if quoted else r.value
        if label == "Disc name to keep":
            value = f"{r.value} (the work's files find each other through this name)"
        rows.append((label, value, _requirement_source(r.source)))
    return rows


def _needs_html(kb: IntakeReport, gloss: _Glossary) -> str:
    host, guest = kb.layers.host, kb.layers.guest
    req_rows = _requirement_rows(kb)
    rows = req_rows if req_rows else _legacy_need_rows(kb)
    have = {w for w, _v, _s in rows}
    runtimes = [r for r in guest.runtime if "opaque" not in r.lower()]
    if req_rows:
        if "Operating system" not in have:
            rows.append(_os_row(kb, runtimes))
        sw = [r for r in runtimes if not any(w in r.lower() for w in _OS_WORDS)]
        if sw:
            rows.append(("Software it uses", _software(kb, sw), "read from the program files"))
        # documentation kinds the declared requirements do not carry (processor, screen)
        for kinds, label in ((("cpu",), "Processor"), (_SCREEN_KINDS, "Screen")):
            for sentence, doc in _doc_hints(kb, "requirements", kinds)[:2]:
                rows.append((label, f"“{sentence}”", f"shipped documentation ({doc})"))
                # a documented display line covers size and colours (as in the legacy rows)
                have |= {"Screen size", "Colour depth"} if label == "Screen" else {label}
        # then what the analysis derived (image-read screen / display) and documented memory
        for label in ("Screen size", "Colour depth", "Memory"):
            if label not in have:
                rows += _derived_rows(kb, label) or [(label, "unknown", "")]
    archs = [a.strip().lower() for a in (host.arch or "").split(",") if a.strip()]
    archs = [a for a in archs if a not in ("unknown", "?")]
    rows.append(
        (
            "Processor",
            ", ".join(dict.fromkeys(_ARCH_WORDS.get(a, a) for a in archs)) or "unknown",
            "read from the program files" if archs else "",
        )
    )
    rows.append(
        (
            "Extra hardware",
            ", ".join(host.peripherals) if host.peripherals else "none found",
            "the analysis" if host.peripherals else "",
        )
    )
    rows.append(("Internet", network_line(kb), "the analysis"))
    order = [
        "Operating system",
        "Processor",
        "Software it uses",
        "Screen",
        "Screen size",
        "Display / colour depth",
        "Colour depth",
        "Memory",
        "Disc name to keep",
        "Extra hardware",
        "Internet",
    ]
    rows.sort(key=lambda r: order.index(r[0]) if r[0] in order else len(order) - 2)
    return _needs_table(kb, rows, gloss)


_SCREEN_KINDS = ("display", "resolution", "screen", "color")


def _software(kb: IntakeReport, runtimes: list[str]) -> str:
    """The runtimes as a reader names them: a catalog family narrowed to the language the code is
    in (``Perl (interpreted script)``, not every language the family covers)."""
    return ", ".join(dict.fromkeys(specific_runtime_label(kb, r) for r in runtimes))


def _os_row(kb: IntakeReport, runtimes: list[str]) -> tuple[str, str, str]:
    """The operating system from the runtimes, else the analysis' base system, else unknown."""
    oses = [r for r in runtimes if any(w in r.lower() for w in _OS_WORDS)]
    if oses:
        return ("Operating system", ", ".join(oses), "read from the program files")
    host = kb.layers.host
    if host.base_os and is_default_base_vm(host.base_vm_rationale):
        # a runtime module's era default: the base image a rebuild starts from, not the work's need
        return (
            "Operating system",
            f"none named by the work; a rebuild would start from {host.base_os}, a common base "
            "system for the software above",
            "the analysis' choice for the rebuild, not a requirement of the work",
        )
    if host.base_os:
        return (
            "Operating system",
            str(host.base_os),
            "the analysis' choice of base system, from the program files",
        )
    return ("Operating system", "unknown", "")


def _legacy_need_rows(kb: IntakeReport) -> list[tuple[str, str, str]]:
    """Section-4 rows for a record written before ``host.requirements`` existed: the shipped
    documentation's sentences, the runtimes and the stored icon layout."""
    guest = kb.layers.guest
    rows: list[tuple[str, str, str]] = []  # (what, value, source)
    os_doc = _doc_hints(kb, "requirements", ("os",))
    runtimes = [r for r in guest.runtime if "opaque" not in r.lower()]
    if os_doc:
        for s, doc in os_doc[:3]:
            rows.append(("Operating system", f"“{s}”", f"shipped documentation ({doc})"))
    else:
        rows.append(_os_row(kb, runtimes))
    cpu_doc = _doc_hints(kb, "requirements", ("cpu",))
    for s, doc in cpu_doc[:2]:
        rows.append(("Processor", f"“{s}”", f"shipped documentation ({doc})"))
    sw = [r for r in runtimes if not any(w in r.lower() for w in _OS_WORDS)]
    if sw:
        rows.append(("Software it uses", _software(kb, sw), "read from the program files"))
    for s, doc in _doc_hints(kb, "requirements", ("software",), stated=True)[:3]:
        rows.append(("Software it uses", f"“{s}”", f"shipped documentation ({doc})"))
    screen_doc = _doc_hints(kb, "requirements", _SCREEN_KINDS)
    for s, doc in screen_doc[:2]:
        rows.append(("Screen", f"“{s}”", f"shipped documentation ({doc})"))
    for label in ("Screen size", "Colour depth", "Memory"):
        got = _derived_rows(kb, label)
        # a documented display line covers size and colours
        rows += got or ([] if screen_doc and label != "Memory" else [(label, "unknown", "")])
    return rows


def _derived_rows(kb: IntakeReport, label: str) -> list[tuple[str, str, str]]:
    """Section-4 rows for ``label`` from what the analysis derived (host screen size / display, the
    stored icon arrangement) or, for memory, the documentation's RAM lines; ``[]`` when none has it."""
    host = kb.layers.host
    if label == "Colour depth":
        return (
            [("Display / colour depth", str(host.display), "the analysis")] if host.display else []
        )
    if label == "Memory":
        return [
            ("Memory", f"“{s}”", f"shipped documentation ({doc})")
            for s, doc in _doc_hints(kb, "requirements", ("ram", "memory"))[:2]
        ]
    rows = [("Screen size", str(host.resolution), "the analysis")] if host.resolution else []
    vol = _finder_volume(kb) or {}
    ci, scr = as_dict(vol.get("custom_icons")), as_dict(vol.get("screen"))
    if ci.get("dominate") and scr.get("smallest_standard_fit"):
        rows.append(
            (
                "Screen size",
                f"the stored icon arrangement is seen whole at {scr['smallest_standard_fit']} "
                "(a Finder layout hint, not the display the work needs)",
                "icon positions stored on the disc",
            )
        )
    return rows


def _needs_table(kb: IntakeReport, rows: list[tuple[str, str, str]], gloss: _Glossary) -> str:
    out = [
        "<h2>4. What it needs to run</h2>",
        '<p class="help">Only what the evidence supports. &ldquo;Unknown&rdquo; means neither the '
        "disc nor the analysis settles it; a live run on period hardware or in an emulator "
        "would.</p>",
        '<table><colgroup><col style="width:18%"><col style="width:57%"><col style="width:25%">'
        "</colgroup><thead><tr><th>what</th><th>needs</th><th>source</th></tr></thead><tbody>",
    ]
    out += [
        f"<tr><td>{html.escape(w)}</td><td>{html.escape(gloss(plain(v)))}</td>"
        f'<td class="muted">{html.escape(s)}</td></tr>'
        for w, v, s in rows
    ]
    out.append("</tbody></table>")
    answers = _answers(kb)
    if len(answers) > 2 and answers[2].answer:
        out.append("<h3>In the analysis' words</h3>" + prose(answers[2].answer, gloss))
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Section 5 — what is at risk
# ---------------------------------------------------------------------------

_LABEL = re.compile(r"^\[[^\]]*\]\s*")
#: ``"<member>: <statement>"`` — the member may itself hold a colon (``1:1_Cover``), the separator
#: is colon + space.
_MEMBER_PREFIX = re.compile(r"^(?P<who>[^\[\]]{1,160}?):\s+(?P<rest>.+)$", re.DOTALL)


def fold_member_lines(texts: Iterable[str]) -> list[tuple[str, list[str]]]:
    """Lines as ``(text, members)`` — ONE entry per distinct line, first-seen order.

    A reader that measures per file writes ``"<member>: <statement>"`` once per member (a disc of
    300 movies gives 300 identical lines). When two or more lines share the statement after a
    ``"<member>: "`` prefix (a leading ``[label]`` is kept with the statement), the prefixes are
    folded into ``members``; a lone line keeps its text whole. Exact repeats collapse too."""
    split: list[tuple[str, str, re.Match[str] | None]] = []
    for t in texts:
        t = " ".join(str(t).split())
        lm = _LABEL.match(t)
        label = lm.group(0) if lm else ""
        body = t[len(label) :]
        split.append((label, body, _MEMBER_PREFIX.match(body)))
    whos: dict[str, set[str]] = defaultdict(set)
    for label, _b, m in split:
        if m:
            whos[label + m.group("rest")].add(m.group("who").strip())
    groups: dict[str, list[str]] = {}
    for label, body, m in split:
        key = label + m.group("rest") if m else ""
        if m and len(whos[key]) > 1:
            members = groups.setdefault(key, [])
            if (who := m.group("who").strip()) not in members:
                members.append(who)
        else:
            groups.setdefault(label + body, [])
    return list(groups.items())


def grouped_risks(risks: Iterable[Any]) -> list[tuple[str, str, list[str]]]:
    """Fidelity risks of THIS work as ``(basis, text, members)``: observed first, then inferred,
    per-file repeats folded (:func:`fold_member_lines`), the property/note pair rendered once.
    Catalogue templates describe a runtime family, not this work, and never appear here."""
    by_basis: dict[str, list[str]] = defaultdict(list)
    for r in risks:
        basis = str(getattr(r, "basis", "observed"))
        if basis != "template":
            by_basis[basis].append(_verify_text(r.property, r.note))
    out: list[tuple[str, str, list[str]]] = []
    for basis in sorted(by_basis, key=lambda b: (b != "observed", b)):
        folded = fold_member_lines(by_basis[basis])
        out += [(basis, t, ms) for t, ms in sorted(folded, key=lambda x: -len(x[1]))]
    return out


def members_note(members: list[str]) -> str:
    """`` — N files, e.g. a, b, c and K more`` (escaped HTML), or ``""``."""
    if not members:
        return ""
    names = list(dict.fromkeys(_name(m) for m in members))
    more = f" and {len(names) - 3} more" if len(names) > 3 else ""
    shown = html.escape(", ".join(names[:3]))
    if len(names) == len(members):
        return f" &mdash; {len(members)} files, e.g. {shown}{more}"
    return f" &mdash; {len(members)} places in {len(names)} file(s): {shown}{more}"


def _risks_html(kb: IntakeReport, gloss: _Glossary, cap: int = 12) -> str:
    use = _network_use(kb)
    groups = [(b, strip_mentioned_hosts(t, use), m) for b, t, m in grouped_risks(kb.fidelity_risks)]
    if not scope_decided(kb):  # a record that took a reply of "unknown" for a decision
        groups = [(b, t.replace(SCOPE_DECIDED_WORDS, SCOPE_OPEN_WORDS), m) for b, t, m in groups]
    out = [
        "<h2>5. What is at risk</h2>",
        '<p class="help">What could be lost or changed when the work moves to another computer. '
        "&ldquo;Seen in the files&rdquo; is measured in this copy; &ldquo;inferred&rdquo; is a "
        "reading of the evidence that a live run has to confirm.</p>",
    ]
    if not groups:
        out.append("<p>No risk specific to this work was found in the files.</p>")
        return "\n".join(out)
    out.append("<ul>")
    for basis, text, members in groups[:cap]:
        label = "seen in the files" if basis == "observed" else "inferred, to be confirmed"
        body = gloss(plain(text))
        if not body:
            continue
        out.append(
            f'<li><span class="tag {html.escape(basis)}">{label}</span> '
            f"{html.escape(body)}{members_note(members)}</li>"
        )
    out.append("</ul>")
    if len(groups) > cap:
        out.append(
            f'<p class="muted">{len(groups) - cap} further risks are listed in the technical '
            "annex.</p>"
        )
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Section 6 — open questions
# ---------------------------------------------------------------------------

_WHO = (
    (
        ("http", "www", "url", "server", "internet", "network", "online", "web", "address"),
        "a live run with its network traffic recorded; the artist or publisher for what the "
        "server sent back",
    ),
    (
        ("year", "date", "publisher", "edition", "credit", "title", "isbn", "author", "artist"),
        "the artist or publisher, or a library / museum catalogue",
    ),
    (
        ("which", "launch", "start", "first", "intended", "meant"),
        "the artist, or documentation from the work's first presentation",
    ),
    (
        (
            "run",
            "timing",
            "speed",
            "colour",
            "color",
            "display",
            "screen",
            "sound",
            "behav",
            "verif",
            "interactiv",
            "traced",
            "navigation",
        ),
        "a live run on period hardware or in an emulator",
    ),
)


def _who_answers(q: str) -> str:
    low = q.lower()
    for words, who in _WHO:
        if any(w in low for w in words):
            return who
    return "the artist, or a person who knows the work"


#: An assumption that talks about the analysis instead of the work ("... is inferred from the
#: presence of ...", "not detailed in the provided information"): a hedge, not a checkable claim.
_SELF_HEDGE = re.compile(
    r"\b(?:inferred|assum\w*|based on|provided (?:information|evidence|facts)|the evidence|"
    r"typical(?:ly)?|likely|presumabl\w*|not (?:detailed|specified|stated|known|documented))\b",
    re.I,
)
_LEADING_ARTICLE = re.compile(r"^(?:The|A|An|It|Its|This|These|That|Those|There)\b")


def assumption_question(assumption: str) -> str:
    """The yes/no question an assumed answer leaves for a human, or ``""`` when the assumption is
    the model hedging about its own inference — that has no answer a person could give
    (2026-10-13: "Is it right that The sequence of operations is inferred from ...?")."""
    text = " ".join(str(assumption or "").split()).rstrip(". ")
    if not text or _SELF_HEDGE.search(text) or re.search(r"[.!?]\s", text):
        return ""
    if _LEADING_ARTICLE.match(text):
        text = text[0].lower() + text[1:]
    return f"Is it right that {text}?"


def open_questions(kb: IntakeReport, cap: int = 8) -> list[tuple[str, str]]:
    """(question, what would answer it) — about the work, never about the tool's own coverage."""
    qs: list[str] = []
    for a in _answers(kb):
        if a.researcher_question:
            qs.append(a.researcher_question)
        elif str(getattr(a.status, "value", a.status)) == AnswerStatus.ASSUMED.value and (
            q := assumption_question(a.assumption)
        ):
            qs.append(q)
    inv = kb.investigation
    qs += [u.question for u in inv.unknowns if u.status != "answered"] if inv is not None else []
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for q in qs:
        if is_about_the_tool(q):
            continue
        text = plain(q)
        if not text or text.lower() in seen:
            continue
        seen.add(text.lower())
        out.append((text, _who_answers(text)))
    return out[:cap]


def _questions_html(kb: IntakeReport, gloss: _Glossary) -> str:
    qs = open_questions(kb)
    out = ["<h2>6. Open questions</h2>"]
    if not qs:
        out.append("<p>The analysis left no open question about the work itself.</p>")
        return "\n".join(out)
    out.append("<ol>")
    out += [
        f'<li>{_inline_md(gloss(q))}<br/><span class="muted">What would answer it: '
        f"{html.escape(who)}.</span></li>"
        for q, who in qs
    ]
    out.append("</ol>")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Section 7 + the document
# ---------------------------------------------------------------------------


def _made_html(kb: IntakeReport, date: str) -> str:
    return (
        "<h2>7. How this report was made</h2>"
        "<p>This report was written automatically by vmctl autopsy, software that examines a "
        "copy of a born-digital artwork without running it. It reads the files themselves: their "
        "formats, the programs and their code, the media, the documentation shipped with the "
        "work, and the names and dates stored on the disc. A language model then reads these "
        "facts and writes the summary answers; every statement it makes is checked against the "
        "facts, and where the facts do not settle a question the report says so.</p>"
        "<p>What this means for confidence: what the report quotes from the disc and its "
        "documentation is as reliable as the disc itself. What it says about how the work runs is "
        "read from the files, not watched on a screen, and needs a live run to confirm. Wording "
        "marked as the analysis&rsquo; reading, or as inferred, is an interpretation to be "
        "checked. The full technical record, with every finding and its evidence, is the "
        "technical annex delivered with this report.</p>"
        f'<p class="muted">Analysed {html.escape(date)} &middot; vmctl autopsy '
        f"{html.escape(__version__)} &middot; analysis reference: {html.escape(kb.job_id or '-')}</p>"
        + (
            f'<p class="muted">Re-rendered {html.escape(kb.rerender.at)} by vmctl autopsy '
            f"{html.escape(kb.rerender.code_version)}: the technical facts were rebuilt from the "
            "stored analysis; the written answers are the original run&rsquo;s.</p>"
            if kb.rerender
            else ""
        )
    )


_CSS = """  :root { color-scheme: light; }
  body { font: 16px/1.6 Georgia, "DejaVu Serif", serif; max-width: 46rem; margin: 2rem auto;
         padding: 0 1.2rem; color: #1a1a1a; }
  h1 { font-size: 1.7rem; margin: 0 0 .2rem; line-height: 1.25; }
  .byline { color: #555; margin: 0 0 1rem; }
  h2 { font-size: 1.25rem; margin-top: 2.2rem; border-bottom: 1px solid #ddd; }
  h3 { font-size: 1.02rem; margin: 1rem 0 .2rem; }
  .brief { background: #faf8f3; border: 1px solid #e6dfcc; border-radius: 8px;
           padding: .4rem 1.1rem .8rem; }
  .brief p { margin: .1rem 0 .5rem; }
  .help, .muted { color: #666; font-size: .9em; }
  table { border-collapse: collapse; width: 100%; margin: .6rem 0; }
  table { table-layout: fixed; }
  th, td { border: 1px solid #ddd; padding: .3rem .5rem; text-align: left; vertical-align: top;
           font-size: .9em; overflow-wrap: break-word; hyphens: auto; }
  th { background: #f6f4ef; }
  .tag { font: .75em/1 sans-serif; padding: .1em .4em; border-radius: 3px; white-space: nowrap; }
  .tag.observed { background: #f7e1dc; color: #7a2b1d; }
  .tag.inferred { background: #eceae4; color: #555; }
  figure.overview { margin: 1.2rem 0; }
  figure.overview svg { max-width: 100%; height: auto; }
  figcaption { color: #666; font-size: .85em; }
  p.downloads { font: .85em sans-serif; }
"""

_PRINT_CSS = """
  @page { size: A4; margin: 20mm 18mm 18mm;
    @bottom-right { content: "page " counter(page) " of " counter(pages); font-size: 8pt;
                    color: #777; } }
  body { font-size: 10.5pt; max-width: none; margin: 0; padding: 0; }
  h2 { break-after: avoid; }
  tr, li, figure { break-inside: avoid; }
"""


#: A disk-image carrier in the source name or a member path (``x.iso``, ``x.iso.unpacked/…``).
#: ``.bin`` only once unpacked as a volume (a bare ``.bin`` is any blob); a ``.cue`` names a disc.
_DISC_IMAGE = re.compile(
    r"\.(?:iso|img|dmg|toast|hfs|cdr|nrg|mdf|cue)(?:\.unpacked)?(?:/|$)|\.bin\.unpacked(?:/|$)",
    re.I,
)
#: The report's own sentences that name the carrier, and their wording for a copy that is no disc
#: (a folder, an archive, a web capture). Applied to the rendered page, never to the facts.
_NOT_A_DISC = (
    ("documentation shipped on the disc", "documentation shipped with the work"),
    ("backed by evidence from the disc", "backed by evidence from the files"),
    ("read directly from the disc's structure", "read directly from the structure of the files"),
    ("the disc does not record it", "the files do not record it"),
    ("the files on the disc", "the files"),
    ("something the disc, a catalogue", "something the files, a catalogue"),
    ("The disc can name several", "The files can name several"),
    ("3. What is on the disc", "3. What is in the copy"),
    ("The content of the disc could not", "The content of the copy could not"),
    ("neither the disc nor the analysis", "neither the files nor the analysis"),
    ("names and dates stored on the disc", "names and dates stored in the files"),
    ("quotes from the disc", "quotes from the files"),
    ("as reliable as the disc itself", "as reliable as the copy itself"),
    ("The disc carries", "The copy carries"),
    ("Nothing on the disc records", "Nothing in the files records"),
    ("When the disc is inserted, the Finder shows", "Opened in the Finder, the copy shows"),
    ("are stored on the disc", "are stored in the files"),
    ("icon positions stored on the disc", "icon positions stored in the files"),
)


def is_disc(kb: IntakeReport) -> bool:
    """Whether the copy came on a disc: a disk image as the source or inside it, or a disc's
    volume (its HFS catalog, a volume name). Otherwise it is a folder, an archive or a web capture.
    Finder metadata alone is no disc: a zip made on a Mac carries ``.DS_Store`` / ``__MACOSX``
    AppleDouble sidecars, and their Finder layout says nothing about the carrier."""
    if kb.source and _DISC_IMAGE.search(kb.source.filename):
        return True
    for f in kb.findings:
        if f.kind == "finder-layout" and f.detail.get("carrier") == "hfs-catalog":
            return True
        if _DISC_IMAGE.search(str(f.target_path or "")):
            return True
    return any(
        "volume name" in str(c.get("source", "")).lower()
        for c in _clues(kb).get("titles") or []
        if isinstance(c, dict)
    )


def work_title(kb: IntakeReport) -> tuple[str, str]:
    """(work title, byline) from the identity rows; the record never names itself here."""
    rows = _identity_rows(kb)
    title = rows["title"][0][0] if rows.get("title") else "Untitled work"
    # the byline names only what the disc or the researcher states — a low-confidence candidate
    # (a software owner string, a catalogue match) stays in the table with its caveat
    by = [
        next((v for v, _s, conf in rows.get(k) or [] if not conf.startswith("low")), "")
        for k in ("maker", "year", "publisher")
    ]
    return title, " · ".join(b for b in by if b)


def render_researcher_report_html(
    kb_bundle: KBBundle, *, date: str = "", for_print: bool = False
) -> str:
    """The complete researcher report (see the module docstring) as one self-contained HTML page;
    ``for_print`` adds the paged CSS for the PDF and drops the download links."""
    kb = kb_bundle.manifest
    gloss = _Glossary()
    title, byline = work_title(kb)
    downloads = (
        ""
        if for_print
        else '<p class="downloads"><a href="researcher-report.pdf" download>Download PDF</a> '
        '&middot; <a href="report.html">Technical annex</a></p>'
    )
    body = "\n".join(
        [
            downloads,
            f"<h1>{html.escape(title)}</h1>",
            f'<p class="byline">{html.escape(byline)}</p>' if byline else "",
            _brief_html(kb, gloss),
            _figure_html(kb),
            _identity_html(kb, gloss),
            _start_html(kb, gloss),
            _inventory_html(kb, gloss),
            _needs_html(kb, gloss),
            _risks_html(kb, gloss),
            _questions_html(kb, gloss),
            _made_html(kb, date or "-"),
        ]
    )
    if not is_disc(kb):
        for disc, copy in _NOT_A_DISC:  # as written and as escaped into the page
            body = body.replace(disc, copy).replace(html.escape(disc), html.escape(copy))
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{html.escape(title)} — researcher report</title>
<style>
{_CSS}{_PRINT_CSS if for_print else ""}</style>
</head>
<body>
{body}
</body>
</html>
"""


__all__ = [
    "GLOSSARY",
    "HTML_NAME",
    "PDF_NAME",
    "fold_member_lines",
    "grouped_risks",
    "inventory",
    "members_note",
    "network_line",
    "open_questions",
    "plain",
    "render_researcher_report_html",
    "work_title",
]
