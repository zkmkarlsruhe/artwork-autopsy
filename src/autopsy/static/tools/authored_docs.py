"""Static tool: ``authored_docs`` — the documentation a publisher or author shipped WITH the work.

A disc's Read Me / lisez-moi / leesmij states in prose what the analysis otherwise has to guess:
which icon to double-click, which OS the work was made for, what to install first, who made it.
This tool EXTRACTS that text plus three kinds of hint from it — never a judgement:

  * ``launch`` — a sentence with an open / double-click / launch / install / drag verb (several
    languages) that names an EXISTING member (case-insensitive, Mac names), with the member path(s);
  * ``requirements`` — OS / RAM / CPU / plug-in / display lines; OS mentions parsed to a family and
    the versions written next to it;
  * ``credits`` — ©, copyright, ISBN, publisher lines with their years.

Each hint carries its source sentence. One ``authored-documentation`` finding per document, at
``Authority.PUBLISHER``: the claim is the publisher's, not a parse of the work's own bytes.

Detection is generic: a readme-class FILE NAME (many languages) in a document format (plain text,
HTML, PDF, RTF, Word), or a classic-Mac SimpleText read-only document (Finder type ``ttro``).
Plain text is decoded from UTF-16 / UTF-8 / MacRoman (CR line ends) / cp1252; HTML through the
stdlib parser; PDF / RTF / Word through the Tika side-car ``extract_meta`` already uses. Parse,
never execute.
"""

from __future__ import annotations

import html
import re
import unicodedata
from html.parser import HTMLParser
from pathlib import Path

from autopsy.domain.graph import is_cruft_member
from autopsy.domain.model import Authority, Confidence, Finding, IntakeReport, Layer
from autopsy.static.registry import register_tool
from autopsy.static.tools._capped_read import read_capped

_TOOL = "authored_docs (shipped documentation text)"

#: Bounds: documents per bundle (shallowest first), candidates read to find them (a readme-named
#: file that holds no text uses one up), bytes read per document, text kept per finding,
#: characters per quoted sentence, hints per kind, member paths per launch hint.
_MAX_DOCS = 16
_MAX_CANDIDATES = 4 * _MAX_DOCS
_MAX_DOC_BYTES = 32 * 1024 * 1024
_MAX_TEXT_BYTES = 1024 * 1024
_MAX_EXCERPT = 6000
_MAX_SENTENCE = 400
_MAX_HINTS = 12
_MAX_PATHS = 8

#: Readme-class names in the languages these discs shipped in. Matched as a word inside the
#: normalised stem (separators folded to spaces), so "Studio 4 - Read Me" and "READ_ME.TXT" hit.
_DOC_WORDS = (
    "read ?me",
    "lisez ?moi",
    "lees ?mij",
    "lies ?mich",
    "leame",
    "leiame",
    "leggimi",
    "lasmig",
    "about",
    "install",
    "installation",
    "instructions?",
    "anleitung",
    "handbuch",
    "manual",
    "guide",
    "help",
    "hilfe",
    "aide",
    "licen[cs]e",
    "lizenz",
    "credits",
    "colophon",
    "impressum",
)
_DOC_NAME = re.compile(rf"(?<![a-z])(?:{'|'.join(_DOC_WORDS)})(?![a-z])")

#: Extensions read as a document (``""`` = extensionless, the classic-Mac norm).
_TEXT_EXTS = frozenset({"", ".txt", ".text", ".md", ".1st", ".me", ".nfo", ".asc"})
_HTML_EXTS = frozenset({".htm", ".html", ".xhtml"})
#: Formats only the Tika side-car turns into text, by extension and by magic.
_TIKA_EXTS = {".pdf": "pdf", ".rtf": "rtf", ".doc": "word", ".docx": "word", ".odt": "odt"}
_TIKA_MAGIC = ((b"%PDF", "pdf"), (b"{\\rtf", "rtf"), (b"\xd0\xcf\x11\xe0", "word"))

#: Bundle directories whose contents belong to an application (a player's own help files), never to
#: the work's documentation.
_BUNDLE_SUFFIXES = frozenset({".app", ".framework", ".saver", ".bundle", ".plugin", ".prefpane"})

#: Launch / install verbs (en, de, fr, nl, es, it) — stems, matched at a word start.
#: Two verb classes. LAUNCH verbs start something (open / double-click / launch / run);
#: SETUP verbs move or install it (insert / install / copy / drag). Both are extracted as hints;
#: only a launch-class sentence may decide an entry point.
_LAUNCH_VERB = re.compile(
    r"\b(?:open|double[- ]?click|click|launch|start|run|execut"
    r"|öffne|doppelklick|klick|starte|ausführ"
    r"|ouvr|double[- ]?cliqu|cliqu|lance|lancez|démarr|exécut"
    r"|dubbelklik|klik|uitvoer"
    r"|abr[ae]|doble clic|inici|ejecut"
    r"|aprire|aprite|doppio clic|avvi|esegu)\w*",
    re.IGNORECASE,
)
_SETUP_VERB = re.compile(
    r"\b(?:insert|install|drag|copy|einleg|installier|zieh|kopier|insér|glisse|copie"
    r"|sleep|kopieer|kopiëer|instal|arrastr|copi|inseri|trascin)\w*",
    re.IGNORECASE,
)

#: Requirement CONTEXT — an OS mention counts as a requirement only in a sentence that states one
#: ("system requirements", "requires", "designed for", "or later" …, several languages) or that
#: also names RAM / CPU; a changelog line ("fixed a crash under Windows 98") stays a hint.
_REQ_HEADING = re.compile(
    r"^[\W_]*(?:(?:minimum|recommended|system|hardware|software|technical)\s+)*"
    r"(?:requirements?|specifications?|systemvoraussetzungen|voraussetzungen|systemanforderungen"
    r"|configuration\s+(?:requise|minimale|système)|systeemeisen|systeemvereisten|vereisten"
    r"|requisitos(?:\s+del\s+sistema)?|requisiti(?:\s+di\s+sistema)?)[\W_]*$",  # **, ##, :, ===
    re.IGNORECASE,
)
_REQ_CONTEXT = re.compile(
    r"\b(?:requirements?|requires?|required|minimum|designed for|runs? (?:on|under)"
    r"|compatible with|works with|for use with|or (?:later|higher|newer|above|better)"
    r"|and (?:later|higher|up|above)|at least|systemvoraussetzungen|voraussetzung\w*|erfordert"
    r"|benötigt|mindestens|oder (?:höher|neuer)|configuration requise|nécessite|requis"
    r"|ou (?:supérieur|plus récent)|vereisten|vereist|minimaal|of (?:hoger|nieuwer)"
    r"|requisitos|requiere|o superior|requisiti|richiede|o superiore)\b",
    re.IGNORECASE,
)

#: Quoted spans — the way a manual names an icon (curly, straight, low-high, guillemet, single).
_QUOTED = re.compile(
    '\u201c([^\u201d]{1,80})\u201d|"([^"]{1,80})"|\u201e([^\u201c\u201d]{1,80})[\u201c\u201d]'
    "|\u00ab\\s?([^\u00bb]{1,80}?)\\s?\u00bb|\u2018([^\u2019]{1,80})\u2019"
    r"|(?<!\w)'([^']{1,80})'(?!\w)"
)

#: Requirement patterns by kind (multi-language where the word differs).
_REQ_PATTERNS: dict[str, re.Pattern[str]] = {
    "os": re.compile(
        r"\b(?:mac\s?os|os\s?x|macos|system\s?[6-9](?:\.\d)?|windows|win\s?(?:3\.1|9[58]|nt|2000|xp)"
        r"|linux|ms-?dos)\b",
        re.IGNORECASE,
    ),
    "ram": re.compile(
        r"\b\d+(?:[.,]\d+)?\s?(?:kb|mb|gb|k|m|mo|go|megabytes?|gigabytes?)\b[^.]{0,40}?"
        r"\b(?:ram|memory|mémoire|memoire|speicher|arbeitsspeicher|geheugen|memoria)\b"
        r"|\b(?:ram|memory|mémoire|speicher|arbeitsspeicher|geheugen|memoria)\b[^.]{0,40}?"
        r"\b\d+(?:[.,]\d+)?\s?(?:kb|mb|gb|mo|go)\b",
        re.IGNORECASE,
    ),
    "cpu": re.compile(
        r"\b(?:680[2-6]0|68k|power\s?pc|ppc|power\s?mac(?:intosh)?|g[345]|pentium|[34]86|intel"
        r"|\d+\s?[mg]hz)\b",
        re.IGNORECASE,
    ),
    "software": re.compile(
        r"\b(?:quicktime|sound\s?manager|shockwave|flash\s?player|java|directx|opengl|acrobat"
        r"|plug-?ins?|realplayer|windows media)\b",
        re.IGNORECASE,
    ),
    "display": re.compile(
        r"\b(?:\d{3,4}\s?[x\u00d7]\s?\d{3,4}|\d{1,2}[- ]?bits?|256\s?colou?rs|thousands of colou?rs"
        r"|millions of colou?rs|monitor|screen resolution|auflösung|résolution)\b",
        re.IGNORECASE,
    ),
}

#: OS mentions → (family, versions written next to it). Mac OS X first: "Mac OS X 10.4" is not
#: classic. A family without a version is still recorded (it says which platform is meant).
_WIN_VER = r"(?:3\.1|95|98|me|nt|2000|xp|vista|7|8|10|11)"
_OS_FAMILIES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "macosx",
        re.compile(
            r"\b(?:mac\s?os\s?x|os\s?x|macos|mac\s?os(?=\s?10\.))\b"
            r"(?:\s*(?:version|v\.?)?\s*(10(?:\.\d+){1,2}))?",
            re.IGNORECASE,
        ),
    ),
    (
        "classic-mac",
        re.compile(
            r"\b(?:system|mac\s?os|systeem|système)(?:\s?software)?\s*([6-9](?:\.\d+){0,2})\b",
            re.IGNORECASE,
        ),
    ),
    (
        "windows",
        re.compile(
            rf"\b(?:windows\b|win(?=\s?{_WIN_VER}\b))\s*\(?\s*({_WIN_VER}(?:\s*(?:/|,|or|and|en|und|et|ou)\s*{_WIN_VER})*)?",
            re.IGNORECASE,
        ),
    ),
    ("linux", re.compile(r"\blinux\b()", re.IGNORECASE)),
    ("dos", re.compile(r"\bms-?dos\b()", re.IGNORECASE)),
)

_VERSION_SEP = re.compile(r"\s*(?:/|,|\bor\b|\band\b|\ben\b|\bund\b|\bet\b|\bou\b)\s*")

_CREDIT = re.compile(
    r"©|\(c\)\s*\d{4}|\bcopyright\b|\ball rights reserved\b|\bisbn\b|\bpublished\b|\bpublisher\b"
    r"|\bco-?production\b|\bproduced by\b|\bcredits\b|\bcd-?rom by\b|\bdesign(?:ed)? by\b"
    r"|\bprogramm(?:ed|ing) by\b|\bverlag\b|\béditions?\b|\buitgeverij\b|\bherausgegeben\b",
    re.IGNORECASE,
)
#: Negation / removal wording ("do not open", "does not run on", "uninstall … by deleting"): such a
#: hint is still extracted for the judge but never DECIDES an entry point or a base VM.
_CONTRARY = re.compile(
    r"n't\b|\b(?:not|never|cannot|nicht|niemals|kein\w*|ne|jamais|niet|nooit|geen|nunca|non"
    r"|uninstall\w*|deinstall\w*|désinstall\w*|deïnstall\w*|remove|delet\w*|trash"
    r"|verwijder\w*|lösch\w*|supprim\w*)\b",
    re.IGNORECASE,
)
_YEAR = re.compile(r"\b(?:19[5-9]\d|20[0-4]\d)\b")
_ISBN = re.compile(r"isbn[\s:-]*((?:97[89][\s-]?)?\d[\d\s-]{8,15}[\dXx])", re.IGNORECASE)

#: Small stop-word sets — enough to name the language of a readme, not a classifier.
_STOPWORDS: dict[str, frozenset[str]] = {
    "en": frozenset(["the", "and", "to", "of", "is", "you", "your", "this", "on", "for", "with"]),
    "de": frozenset(
        ["der", "die", "das", "und", "ist", "sie", "nicht", "mit", "auf", "für", "ein", "eine"]
    ),
    "fr": frozenset(["le", "la", "les", "et", "est", "vous", "pour", "dans", "des", "une", "sur"]),
    "nl": frozenset(["de", "het", "een", "en", "van", "je", "op", "voor", "niet", "met"]),
    "es": frozenset(["el", "los", "las", "y", "es", "para", "con", "una", "por", "del"]),
    "it": frozenset(["il", "lo", "gli", "e", "è", "per", "con", "una", "che", "di"]),
}


def is_documentation_name(name: str) -> bool:
    """Whether a member's file name reads as readme-class documentation (any listed language)."""
    folded = unicodedata.normalize("NFKD", name.casefold())
    folded = "".join(c for c in folded if not unicodedata.combining(c))
    return bool(_DOC_NAME.search(re.sub(r"[-_.\s]+", " ", folded)))


def _norm(s: str) -> str:
    return " ".join(unicodedata.normalize("NFC", s).casefold().split())


def _finder_type(path: Path) -> str | None:
    """The Finder type of ``path`` from its AppleDouble sidecar (the ``mac_resource`` parser)."""
    sidecar = path.with_name("._" + path.name)
    if not sidecar.is_file():
        return None
    from autopsy.static.tools.mac_resource import _analyze

    try:
        code = _analyze(read_capped(sidecar, 4096)).get("type_code")
    except OSError:
        return None
    # An extractor that cannot read Finder info writes it zeroed: unset, not a type.
    return code if isinstance(code, str) and code.strip("\x00 ") else None


def _doc_format(path: Path, finder_type: str | None) -> str | None:
    """``text`` / ``html`` / a Tika format (``pdf`` …) for a readable document, else ``None``.
    A failed read raises ``OSError`` — the caller records the file as unreadable, not as absent."""
    head = read_capped(path, 512)
    low = head.lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    ext = path.suffix.lower() if len(path.suffix) <= 6 else ""
    for magic, fmt in _TIKA_MAGIC:
        if head.startswith(magic):
            return fmt
    if ext in _TIKA_EXTS:
        return _TIKA_EXTS[ext]
    if ext in _HTML_EXTS or low.startswith((b"<html", b"<!doctype html")):
        return "html"
    if finder_type in ("TEXT", "ttro") or (finder_type is None and ext in _TEXT_EXTS):
        return "text"  # a Finder type other than text (an "Install" APPL) is not a document
    return None


def _decode_plain(data: bytes, mac: bool) -> str | None:
    """Decode a plain-text document; ``None`` when the bytes are not text."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", "replace")
    elif len(data) >= 4 and data[1::2].count(0) > len(data) // 4:
        text = data.decode("utf-16-le", "replace")  # BOM-less UTF-16 (Windows Notepad)
    elif len(data) >= 4 and data[0::2].count(0) > len(data) // 4:
        text = data.decode("utf-16-be", "replace")
    else:
        try:
            text = data.removeprefix(b"\xef\xbb\xbf").decode("utf-8")
        except UnicodeDecodeError:
            classic = mac or (b"\r" in data and b"\n" not in data)
            text = data.decode("mac_roman" if classic else "cp1252", "replace")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    controls = sum(1 for c in text if unicodedata.category(c) == "Cc" and c not in "\n\t\f")
    return None if not text.strip() or controls > len(text) * 0.05 else text


class _HTMLText(HTMLParser):
    """HTML → text: a paragraph break at block elements, one line per list item / row / ``br`` (as
    a "• " item, so a requirements list stays one section), source whitespace collapsed as a browser
    does, script/style dropped."""

    _BLOCK = frozenset(
        "p div h1 h2 h3 h4 h5 h6 table ul ol title pre blockquote".split()  # noqa: SIM905
    )
    _LINE = frozenset("li br tr dt dd".split())  # noqa: SIM905

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0
        self._pre = 0  # inside <pre>: whitespace is content (line and paragraph breaks)
        self._br = False  # a <br> with no text after it yet — a second one is a paragraph break

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "pre":
            self._pre += 1
        if tag in ("script", "style"):
            self._skip += 1
        elif (tag == "br" and self._br) or tag in self._BLOCK:
            self.parts.append("\n\n")
        elif tag in self._LINE:
            self.parts.append("\n\u2022 ")
        elif tag in ("td", "th"):
            self.parts.append(" ")
        self._br = tag == "br" or (self._br and tag not in self._BLOCK)

    def handle_endtag(self, tag: str) -> None:
        if tag == "pre":
            self._pre = max(0, self._pre - 1)
        if tag in ("script", "style"):
            self._skip = max(0, self._skip - 1)
        elif tag in self._BLOCK:
            self.parts.append("\n\n")

    def handle_data(self, data: str) -> None:
        if self._skip:
            return
        if data.strip():
            self._br = False
        self.parts.append(data if self._pre else re.sub(r"\s+", " ", data))


def _html_text(data: bytes) -> str:
    m = re.search(rb"charset=[\"']?([\w.-]+)", data[:4096], re.IGNORECASE)
    enc = m.group(1).decode("ascii", "replace") if m else "utf-8"
    try:
        raw = data.decode(enc)
    except (LookupError, UnicodeDecodeError):
        raw = data.decode("cp1252", "replace")
    parser = _HTMLText()
    parser.feed(raw.replace("\r\n", "\n").replace("\r", "\n"))
    parser.close()
    return html.unescape("".join(parser.parts))


def _tika_text(data: bytes) -> str | None:
    """The document text Tika extracts (root block), or ``None`` when the side-car is unavailable."""
    from autopsy.static.tools.extract_meta import _request_rmeta, _tika_base_url

    base = _tika_base_url()
    blocks = _request_rmeta(base, data) if base else None
    if not blocks:
        return None
    text = str(blocks[0].get("X-TIKA:content") or "")
    return text if text.strip() else None


_LIST_ITEM = re.compile(r"\s*(?:\d{1,2}[.)]|[-*\u2022])\s")


#: Marker :func:`_sentences` emits at a blank line (a paragraph break), never a sentence itself.
_PARA = "\n"


def _sentences(text: str) -> list[str]:
    """Paragraphs split into sentences. A line break is a soft wrap (joined) unless the line ends
    in punctuation or the next one starts a list item ("1)", "-"). A blank line yields ``_PARA``."""
    chunks: list[list[str]] = [[]]
    prev = ""
    for line in text.split("\n"):
        if (
            not line.strip()
            or prev.rstrip().endswith((".", ":", ";", "!", "?"))
            or (_LIST_ITEM.match(line))
        ):
            chunks.append([])
        chunks[-1].append(line)
        prev = line
    out: list[str] = []
    for chunk in chunks:
        if chunk and not chunk[0].strip() and out and out[-1] != _PARA:
            out.append(_PARA)
        flat = " ".join(" ".join(chunk).split())
        out += [s[:_MAX_SENTENCE] for s in re.split(r"(?<=[.!?;])\s+", flat) if len(s) >= 3]
    return out


def _language(text: str) -> str | None:
    words = re.findall(r"\w+", text.casefold())[:3000]
    hits = {lang: sum(w in sw for w in words) for lang, sw in _STOPWORDS.items()}
    best = max(hits, key=lambda k: hits[k])
    return best if hits[best] >= 3 else None


def _member_index(root: Path, files: list[Path]) -> dict[str, list[str]]:
    """Normalised member name (and extension-less stem) → member paths, files and folders."""
    from autopsy.static.tools.entry_point import _rel, _under_excluded

    index: dict[str, list[str]] = {}
    dirs = {
        d
        for f in files
        for d in f.parents
        if d != root and root in d.parents and not is_cruft_member(_rel(root, d))
    }
    for p in [*files, *sorted(dirs)]:
        rel = _rel(root, p)
        if p.name.startswith("._") or _under_excluded(rel):
            continue
        names = {_norm(p.name)}
        if p.suffix and len(p.suffix) <= 6:
            names.add(_norm(p.stem))
        for n in names:
            if n:
                index.setdefault(n, []).append(rel)
    return index


def _strong(name: str) -> bool:
    """A name distinctive enough to match unquoted: has an extension, a space or a digit."""
    return len(name) >= 5 and any(c in name for c in ". 0123456789")


def _named_members(
    sentence: str, index: dict[str, list[str]], strong: list[str]
) -> dict[str, list[str]]:
    """Member names a sentence mentions — quoted spans exactly, distinctive names anywhere."""
    hits: dict[str, list[str]] = {}
    for m in _QUOTED.finditer(sentence):
        n = _norm(next(g for g in m.groups() if g is not None))
        if n in index:
            hits[n] = index[n]
    low = _norm(sentence)
    for n in strong:
        if n in hits:
            continue
        i = low.find(n)
        while i != -1:
            j = i + len(n)
            if (i == 0 or not low[i - 1].isalnum()) and (j == len(low) or not low[j].isalnum()):
                hits[n] = index[n]
                break
            i = low.find(n, i + 1)
    # A name inside a longer hit ("x" within "x.saver") is the same mention.
    return {n: p for n, p in hits.items() if not any(n != o and n in o for o in hits)}


def _os_mentions(sentence: str) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    taken: list[tuple[int, int]] = []
    for family, pat in _OS_FAMILIES:
        for m in pat.finditer(sentence):
            if any(a <= m.start() < b for a, b in taken):
                continue  # "Mac OS X" already read as macosx — not also classic
            taken.append(m.span())
            raw = m.group(1) or ""
            versions = [v.lower() for v in re.split(_VERSION_SEP, raw) if v]
            mention: dict[str, object] = {"family": family, "versions": versions}
            if mention not in out:
                out.append(mention)
    return out


def _hints(
    sentences: list[str], index: dict[str, list[str]], strong: list[str], self_rel: str
) -> tuple[list[dict[str, object]], list[dict[str, object]], list[dict[str, object]]]:
    launch: list[dict[str, object]] = []
    reqs: list[dict[str, object]] = []
    credits: list[dict[str, object]] = []
    # A "System requirements:" lead-in makes the lines after it requirement context, for as long as
    # they keep naming requirements (a list of OS / RAM / CPU items); the first other line ends it.
    carry = heading = False
    for s in sentences:
        if s == _PARA:  # a paragraph break ends the section, unless it follows the heading itself
            carry = carry and heading
            continue
        starts, setups = _LAUNCH_VERB.findall(s), _SETUP_VERB.findall(s)
        if len(launch) < _MAX_HINTS and (starts or setups):
            named = {
                n: [p for p in paths if p != self_rel][:_MAX_PATHS]
                for n, paths in _named_members(s, index, strong).items()
            }
            named = {n: p for n, p in named.items() if p}
            if named:
                launch.append(
                    {
                        "sentence": s,
                        "verbs": sorted({v.lower() for v in starts + setups}),
                        "action": "launch" if starts else "setup",
                        "names": sorted(named),
                        "members": sorted({p for paths in named.values() for p in paths}),
                        "negated": bool(_CONTRARY.search(s)),
                    }
                )
        context = bool(_REQ_CONTEXT.search(s))
        kinds = [k for k, pat in _REQ_PATTERNS.items() if pat.search(s)]
        if len(reqs) < _MAX_HINTS and kinds:
            reqs.append(
                {
                    "sentence": s,
                    "kinds": kinds,
                    "os": _os_mentions(s),
                    "requirement": context
                    or carry
                    or ("os" in kinds and ("ram" in kinds or "cpu" in kinds)),
                    "negated": bool(_CONTRARY.search(s)),
                }
            )
        # A heading: a requirement LABEL ("System requirements", "Configuration requise"), with or
        # without a colon, or any requirement-context line ending in ":". A prose sentence ("No
        # installation required.") is neither.
        heading = bool(_REQ_HEADING.match(s)) or (context and s.rstrip().endswith(":"))
        carry = heading or (carry and bool(kinds))
        if len(credits) < _MAX_HINTS and _CREDIT.search(s):
            hint: dict[str, object] = {"sentence": s, "years": sorted(set(_YEAR.findall(s)))}
            if isbn := _ISBN.search(s):
                hint["isbn"] = re.sub(r"[\s-]", "", isbn.group(1)).upper()
            credits.append(hint)
    return launch, reqs, credits


#: Bound on the paths the "no documentation found" finding lists per category.
_MAX_LISTED = 20
#: Extensions of a text-like file that is NOT readme-class — counted when no document is found, so
#: the judge sees what the name filter passed over.
_TEXTLIKE_EXTS = (_TEXT_EXTS - {""}) | _HTML_EXTS | frozenset(_TIKA_EXTS)


def _doc_candidates(
    root: Path, files: list[Path], search: dict[str, object]
) -> list[tuple[Path, str, str | None]]:
    """(path, format, Finder type) of every document candidate, shallowest first; format
    ``unreadable`` when the file could not be opened.

    ``search`` receives what was walked and passed over: files searched, text-like files that are
    not readme-class (``not_classified``), readme-class names that are no document format."""
    from autopsy.static.tools.entry_point import _rel

    out: list[tuple[Path, str, str | None]] = []
    searched = 0
    passed: list[str] = []
    passed_kinds: dict[str, int] = {}
    named_other: list[str] = []
    for f in files:
        rel = _rel(root, f)
        if f.name.startswith("._") or any(
            Path(part).suffix.lower() in _BUNDLE_SUFFIXES for part in Path(rel).parts[:-1]
        ):
            continue
        searched += 1
        named = is_documentation_name(f.name)
        has_sidecar = f.with_name("._" + f.name).is_file()
        ftype = _finder_type(f) if has_sidecar else None
        if not named and ftype != "ttro":  # SimpleText read-only is a readme whatever its name
            ext = f.suffix.lower()
            kind = "Finder type TEXT" if ftype == "TEXT" else ext if ext in _TEXTLIKE_EXTS else ""
            if kind:
                passed_kinds[kind] = passed_kinds.get(kind, 0) + 1
                passed.append(rel)
            continue
        try:
            fmt = _doc_format(f, ftype)
            oversized = f.stat().st_size > _MAX_DOC_BYTES
        except OSError:
            out.append((f, "unreadable", ftype))  # a document we could not open is not an absence
            continue
        if fmt == "text" and oversized:
            named_other.append(f"{rel} (over {_MAX_DOC_BYTES >> 20} MiB: no plain-text readme)")
        elif fmt is None:
            named_other.append(f"{rel} (Finder type {ftype})" if ftype else rel)
        else:
            out.append((f, fmt, ftype))  # an oversized PDF / HTML is still a document (unread)
    search.update(
        files_searched=searched,
        not_classified={
            "count": len(passed),
            "by_kind": passed_kinds,
            "paths": passed[:_MAX_LISTED],
        },
        named_not_documents=named_other[:_MAX_LISTED],
    )
    return out


def _read(root: Path) -> tuple[list[dict[str, object]], dict[str, object]]:
    """The shipped documents under ``root`` (see :func:`read_documentation`) and the search record."""
    from autopsy.static.tools.entry_point import _files, _rel

    files = _files(root)
    search: dict[str, object] = {}
    docs = _doc_candidates(root, files, search)
    if not docs:
        return [], search
    index = _member_index(root, files)
    strong = sorted((n for n in index if _strong(n)), key=len, reverse=True)
    out: list[dict[str, object]] = []
    not_text: list[str] = []
    for i, (path, fmt, ftype) in enumerate(docs):
        if len(out) >= _MAX_DOCS or i >= _MAX_CANDIDATES:
            search["candidates_not_read"] = [_rel(root, p) for p, _, _ in docs[i:]][:_MAX_LISTED]
            search["candidates_not_read_count"] = len(docs) - i
            break
        rel = _rel(root, path)
        note = ""
        how = {"html": "HTML text", "text": "plain text"}.get(fmt, "Tika text")
        text: str | None = None
        try:
            if fmt == "unreadable":
                raise OSError("the file could not be opened")
            if path.stat().st_size > _MAX_DOC_BYTES:
                raise OSError(f"over {_MAX_DOC_BYTES >> 20} MiB, not read")
            data = read_capped(path, _MAX_TEXT_BYTES if fmt in ("text", "html") else _MAX_DOC_BYTES)
        except OSError as exc:
            note = f"text not extracted (read failed: {exc.strerror or exc})"
        else:
            if fmt == "html":
                text = _html_text(data)
            elif fmt == "text":
                text = _decode_plain(data, mac=ftype in ("TEXT", "ttro"))
                if text is None and ftype is None:
                    not_text.append(rel)  # a readme-named file that holds no text: no document
                    continue
                if text is None:  # the Finder says text: a document whose bytes did not decode
                    note = "text not extracted (the bytes did not decode as text)"
            else:
                text = _tika_text(data)
                if text is None:
                    note = (
                        "text not extracted (Tika side-car unavailable or the bytes hold no text)"
                    )
        text = re.sub(r"\n{3,}", "\n\n", "\n".join(ln.rstrip() for ln in (text or "").splitlines()))
        text = text.strip()
        launch, reqs, credits = _hints(_sentences(text), index, strong, rel)
        out.append(
            {
                "path": rel,
                "format": fmt,
                "finder_type": ftype,
                "text_source": how if text else "",
                "language": _language(text) if text else None,
                "chars": len(text),
                "excerpt": text[:_MAX_EXCERPT],
                "excerpt_truncated": len(text) > _MAX_EXCERPT,
                "launch": launch,
                "requirements": reqs,
                "credits": credits,
                "note": note,
            }
        )
    if not_text:
        prior = search.get("named_not_documents")
        named = list(prior) if isinstance(prior, list) else []
        search["named_not_documents"] = (named + [f"{p} (no text)" for p in not_text])[:_MAX_LISTED]
    return out, search


def read_documentation(root: Path) -> list[dict[str, object]]:
    """Every shipped document under the workspace ``root``: text excerpt, language and hints.

    Honours the ``entry_point`` file filter (cruft, opaque subtrees, vendored artifacts) — call it
    inside the same exclusion context."""
    return _read(root)[0]


def _search_finding(docs: list[dict[str, object]], search: dict[str, object]) -> Finding | None:
    """ONE volume-level ``documentation-search`` finding when no document's text was read: none
    found (with what was searched and what was passed over, so the judge can overrule the name
    filter), or documents present but unreadable — never reported as "none"."""
    unreadable = [str(d["path"]) for d in docs if not d.get("chars")]
    if docs and len(unreadable) < len(docs):
        return None  # some shipped text was read: the per-document findings carry it
    passed = search.get("not_classified")
    count = passed.get("count", 0) if isinstance(passed, dict) else 0
    not_read = search.get("candidates_not_read_count") or 0
    raw = search.get("unexpanded")
    unexpanded = [str(c) for c in raw] if isinstance(raw, list) else []
    if not docs and not_read:
        status = "incomplete"
        summary = (
            f"documentation search INCOMPLETE: {not_read} readme-class candidate(s) not read "
            f"(bound of {_MAX_CANDIDATES} reached, none of those read held text) — not an absence"
        )
    elif not docs and unexpanded:
        status = "incomplete"
        summary = (
            f"documentation search INCOMPLETE: {len(unexpanded)} archive/disc image(s) not "
            f"expanded ({', '.join(unexpanded[:_MAX_LISTED])}) — their content was never "
            "searched, not an absence"
        )
    elif docs:
        status = "present-unreadable"
        summary = (
            f"shipped documentation PRESENT but UNREADABLE: {len(docs)} document(s) found "
            f"({', '.join(unreadable[:_MAX_LISTED])}), no text extracted — not an absence"
        )
    else:
        status = "none-found"
        summary = (
            f"no shipped documentation found: {search.get('files_searched', 0)} file(s) searched "
            "for readme-class names and SimpleText read-only documents; "
            f"{count} text-like file(s) not classified as documentation"
        )
    detail: dict[str, object] = {
        "scope": "volume",
        "status": status,
        "unreadable": unreadable,
        "searched": {
            "files": search.get("files_searched", 0),
            "name_patterns": list(_DOC_WORDS),
            "finder_types": ["ttro (any name)", "TEXT (readme-class name)"],
            "formats": ["plain text", "HTML", "PDF", "RTF", "Word", "ODT"],
            "not_searched": "application-bundle contents (.app, .framework, …), OS cruft, "
            "opaque dependency subtrees",
        },
        "not_classified": passed,
        "named_not_documents": search.get("named_not_documents") or [],
        "candidates_not_read": search.get("candidates_not_read") or [],
        "unexpanded_containers": unexpanded[:_MAX_LISTED],
    }
    return Finding(
        kind="documentation-search",
        layer=Layer.GUEST,
        summary=summary,
        detail=detail,
        evidence=(
            "readme-class file-name patterns + Finder types over the bundle tree; an absence of a "
            "name match, not a reading of every file — the passed-over text-like files are listed"
        ),
        source_tool=_TOOL,
        confidence=Confidence.MEDIUM,
    )


def _unexpanded_containers(context: IntakeReport, root: Path) -> list[str]:
    """Archives / disc images ``unpack`` flagged as NOT expanded (no extractor, extractor failed,
    bomb guard, job allowance spent, recursion stopped) — content no name search has seen. One
    expanded since (the member pass unpacks what the recursion left) is no longer a gap."""
    from autopsy.static.tools.entry_point import _rel

    out: list[str] = []
    for f in context.findings:
        if not (
            f.kind == "re-deep-read"
            and f.source_tool.startswith("unpack")
            and f.detail.get("status") == "flagged"
        ):
            continue
        if f.target_path:
            out.append(_rel(root, Path(f.target_path)))
        containers = f.detail.get("containers")
        out += [str(c) for c in containers] if isinstance(containers, list) else []
    return [c for c in dict.fromkeys(out) if not (root / f"{c}.unpacked").is_dir()]


@register_tool(
    name="authored_docs",
    phases=(1,),
    description="Shipped readme/manual text + launch, requirement and credit hints (publisher).",
)
def authored_docs(target: str, context: IntakeReport) -> list[Finding]:
    """One ``authored-documentation`` finding per shipped document (whole-bundle, like
    ``entry_point``: a per-member call is skipped, the bundle-root call walks the tree), plus one
    ``documentation-search`` finding when no document's text was read."""
    from autopsy.static.tools.entry_point import (
        _EXCLUDE_ROOTS,
        _opaque_exclude_roots,
        _workspace_root,
    )

    if any(part.endswith(".unpacked") for part in Path(target).parts):
        return []
    root = _workspace_root(target)
    if not root.is_dir():
        return []
    token = _EXCLUDE_ROOTS.set(_opaque_exclude_roots(context, root))
    try:
        docs, search = _read(root)
    finally:
        _EXCLUDE_ROOTS.reset(token)
    search["unexpanded"] = _unexpanded_containers(context, root)
    findings: list[Finding] = []
    for d in docs:
        counts = ", ".join(f"{len(v)} {k}" for k, v in d.items() if isinstance(v, list))
        findings.append(
            Finding(
                kind="authored-documentation",
                layer=Layer.GUEST,
                summary=(
                    f"shipped documentation {d['path']} ({d['format']}, "
                    f"{d['language'] or 'language unknown'}): {counts} hint(s)"
                ),
                detail=d,
                evidence=(
                    f"{d['text_source'] or 'no text'} of {d['path']}; hints are pattern "
                    "extractions with their source sentence — the publisher's claim, to be judged"
                ),
                source_tool=_TOOL,
                confidence=Confidence.MEDIUM,
                authority=Authority.PUBLISHER,
                target_path=str(d["path"]),
            )
        )
    if (absent := _search_finding(docs, search)) is not None:
        findings.append(absent)
    return findings
