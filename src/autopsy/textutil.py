"""Leaf string utilities — NO autopsy imports, so any layer can use them without a cycle.

The surrogate helpers exist because a classic-Mac / Japanese-Director work carries non-UTF-8 bytes
(Shift-JIS / MacRoman) in its MEMBER NAMES. The OS ``surrogateescape`` handler smuggles those bytes
through Python strings as lone ``\\udcXX`` surrogates so nothing is lost — but they must be handled
at two different boundaries:

* STORAGE (``artifacts.utf8_safe``): make the string strictly UTF-8-encodable by turning surrogates
  into VISIBLE ``\\udcXX`` escapes — lossless, machine-safe, but ugly to a human.
* DISPLAY (``readable_text`` here): reconstruct the original bytes and decode them with the most
  likely legacy codec, so a Japanese cast name reads as Japanese in the conservator-facing report.
"""

from __future__ import annotations

import re
from collections.abc import Collection

#: Legacy filename codecs tried, in order, to recover surrogate-escaped bytes into readable text.
#: cp932 = Shift-JIS (Japanese Director/Mac works); euc-jp; mac_roman (classic Mac); cp1252 last.
_RECOVER_CODECS = ("cp932", "euc-jp", "mac_roman", "cp1252")


def readable_text(text: str) -> str:
    """RENDER-time recovery of surrogate-escaped filenames into human-readable text.

    Reconstructs the original bytes behind lone ``\\udcXX`` surrogates and decodes them with the
    first legacy codec that succeeds, so a Shift-JIS / MacRoman member name reads correctly instead
    of as ``\\udcXX`` mojibake. Display ONLY — never mutate the STORED path (citation-matching runs
    against the real surrogate-escaped workspace path).

    No surrogates → returned unchanged. Nothing decodes → visible-escape fallback (never raises).
    """
    if not text or not any("\ud800" <= c <= "\udfff" for c in text):
        return text
    try:
        raw = text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return text.encode("utf-8", "backslashreplace").decode("utf-8")
    for enc in _RECOVER_CODECS:
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def decode_source(data: bytes) -> str:
    """Decode source-FILE bytes into text, honouring legacy encodings — a Japanese-Director cast
    script (``.ls``) or a classic-Mac source carries Shift-JIS / MacRoman CONTENT, not UTF-8. A plain
    ``decode('utf-8', 'replace')`` turns its comments into ``�`` junk that then reads as empty
    (filtered as noise), so the artist's Japanese words are lost. Try UTF-8 first (the common case,
    and correct for ASCII), then the same legacy codecs as :func:`readable_text`; last resort is
    latin-1, which never fails and preserves the bytes 1:1 for a downstream regex."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    for enc in _RECOVER_CODECS:
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1")


# --- personal contact data -------------------------------------------------------------------------
# A work's content carries other people's addresses: a conference disc ships speakers' texts with
# their mail addresses, a readme the author's phone. Reports, KB docs and model prompts reproduce work
# content, so personal contact data is MASKED before it reaches any of them (``mask_personal_contacts``);
# organisational role addresses (info@, desk@, listserv@ …), domains and URLs stay — they identify a
# publisher, not a person. A postal address is masked where a street name with its house number shows
# it (``…straße 46/2 48153 City``, ``12 Main Street``); a bare city is not an address.

#: Local parts that name a function, not a person — kept verbatim (lower-cased compare).
_ROLES = (
    "abuse admin administrator anonymous contact desk editor editors education enquiries feedback "
    "ftp general git hello help hostmaster info inquiries kontakt legal license licensing listserv "
    "mailer-daemon privacy security "
    "majordomo marketing media news newsletter no-reply noreply office orders post postmaster "
    "presse press redaktion root sales service services shop subscribe subscriptions support team "
    "unsubscribe webmaster www"
)
_ROLE_LOCALPARTS = frozenset(_ROLES.split())
#: ``local@domain.tld`` with an alphabetic TLD (``pkg@1.2.3`` is a version, not an address) and not a
#: HiDPI asset name (``icon@2x.png``).
#: Nor the volume of a classic-Mac colon path (``art@home.org:Movies:clip.mov``): a name, not an address
#: (a path part follows the colon — ``**j@x.org:**`` / ``<b>j@x.org:</b>`` is a formatted address).
_EMAIL = re.compile(
    r"(?<![\w.+/\\-])([\w.+-]+)@(?!\d+x\.)((?:[\w-]+\.)+[A-Za-z]{2,24})(?!\.?[\w/\\-]|:\w)",
    re.UNICODE,
)
#: A file-name suffix is not a TLD: ``ext@example.org.xpi`` is an extension package, not an address.
#: Suffixes that ARE country TLDs (.pl .md .py .sh .ls) are left out — a personal address wins there.
#: Together with the ``/``/``\\`` guards above, a FILESYSTEM path shaped like an address (a Firefox
#: extension dir ``ext@example.org/``) is left intact, so paths stay resolvable.
_SUFFIXES = (
    "aif aiff app avi bat bin bmp cct cfg class crx css cst csv cxt dat dcr dir dll dmg doc dxr "
    "exe fla gif hqx htm html icns ico img ini iso jar java jpeg jpg js json lingo log mid midi "
    "mov mp3 mp4 mpeg mpg pct pdf php pict png qt rdf rsrc rtf sea sit svg swf tif tiff txt wav "
    "wrl xml xpi zip"
)
_FILE_SUFFIXES = frozenset(_SUFFIXES.split())
#: A number after a phone label (``tel: 0721 8100``, ``Fax. +49 …``), or an international number with
#: at least two separators (``+31 20 626 6262``). Separators exclude newlines: a match never spans lines.
_PHONE_LABELLED = re.compile(
    r"(?i)\b(tel|phone|telephone|telefon|fax|mobile)\b(?=[.: \t*_`<])"
    # separator, incl. inline formatting around label and number (Markdown ``*_` ``, an opening or
    # closing ``<b>``/``<code>`` tag: ``<b>Phone:</b> …`` is the rendered ``**Phone:** …``)
    r"(\.?(?:[*_`]+|</?(?:code|b|strong|em|i)>)?[ \t]*:?[ \t]*"
    r"(?:[*_`]+|</?(?:code|b|strong|em|i)>)?[ \t]*)"
    r"(\+?\(?\d[\d \t()./-]{5,}\d)"
)
_PHONE_INTL = re.compile(
    r"(?<![\w+])\+\d{1,3}[ \t.-](?:\(0\)[ \t.-]?)?\(?\d{1,5}\)?[ \t./-]\d{2,}(?:[ \t./-]?\d{2,})*"
)
#: An international number written without separators (``+4917699032030``).
_PHONE_BARE = re.compile(r"(?<![\w+])\+\d{9,15}(?!\d)")
#: A street with its house number (and a postcode + city right after): ``Hafenstraße 46/2 48153
#: City`` (a capitalised compound ending in a street word), ``12 Main Street``, ``Via Roma 12``. A
#: street word alone, without its name and number, is no address.
_CITY = r"(?:,?\s+\d{4,5}(?:\s+[A-Z\u00c0-\u00de][\w\u00c0-\u024f-]+)?)?"
_STREET = re.compile(
    r"(?:\b[A-Z\u00c0-\u00de][\w\u00c0-\u024f-]+(?:straße|strasse|str\.|weg|gasse|allee|platz"
    r"|damm|straat|laan|gracht|plein)\s+\d{1,3}[a-z]?(?:\s*[/-]\s*\d{1,3}[a-z]?)?"
    r"|\b\d{1,4}[a-z]?\s+(?:[A-Z][\w-]*\s+){1,3}(?:Street|St\.|Road|Rd\.|Avenue|Ave\.|Lane"
    r"|Boulevard|Blvd\.)"
    r"|\b(?:Rue|Via|Calle|Avenida)\s+(?:[\w\u00c0-\u024f'-]+\s+){1,3}\d{1,4}[a-z]?)(?![\w])" + _CITY
)
_MASK = "…"  # …
_ANY_DIGIT_OR_AT = re.compile(r"[\d@]")


_URL = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)


def _mask_email(m: re.Match[str]) -> str:
    local, domain = m.group(1), m.group(2)
    if local.lower() in _ROLE_LOCALPARTS or domain.rsplit(".", 1)[-1].lower() in _FILE_SUFFIXES:
        return m.group(0)
    return f"{local[0]}{_MASK}@{domain}"


def _mask_phone(number: str) -> str:
    digits = sum(c.isdigit() for c in number)
    if digits < 6:
        return number
    lead = re.match(r"\+\d{1,3}", number)
    return f"{lead.group(0)} {_MASK}" if lead else _MASK


def _mask_outside_urls(text: str, keep: Collection[str]) -> str:
    text = _EMAIL.sub(lambda m: m.group(0) if m.group(0) in keep else _mask_email(m), text)
    text = _PHONE_LABELLED.sub(lambda m: m.group(1) + m.group(2) + _mask_phone(m.group(3)), text)
    text = _PHONE_INTL.sub(lambda m: _mask_phone(m.group(0)), text)
    text = _PHONE_BARE.sub(lambda m: _mask_phone(m.group(0)), text)
    return _STREET.sub(_MASK, text)


def mask_personal_contacts(text: str, keep: Collection[str] = ()) -> str:
    """``text`` with personal e-mail addresses and phone numbers masked (``j…@example.org``,
    ``+31 …``). Role addresses (``info@``), domains, http(s) URLs and address-shaped file paths are
    kept, and so is every address-shaped name in ``keep`` (the work's own identifiers, e.g. a
    volume name the record has to print verbatim). Idempotent."""
    if not text or not _ANY_DIGIT_OR_AT.search(text):  # (a street address carries its number)
        return text
    if "://" not in text:
        return _mask_outside_urls(text, keep)
    # An http(s) URL is an endpoint the work calls (an address or number in its query included):
    # URLs stay as found, only the text between them is masked.
    out, last = [], 0
    for u in _URL.finditer(text):
        out += [_mask_outside_urls(text[last : u.start()], keep), u.group(0)]
        last = u.end()
    out.append(_mask_outside_urls(text[last:], keep))
    return "".join(out)


#: Structured fields that hold an identifier or a member PATH, never prose: a Firefox extension id is
#: ``name@domain``, a member may be called ``main@home.dir`` — rewriting either breaks a reference.
_KEEP_KEYS = frozenset(
    [
        "id",
        "from",
        "to",
        "ref",
        "refs",
        "references",
        "source",
        "target",
        "path",
        "paths",
        "file",
        "files",
        "member",
        "members",
        "dir",
        "outdir",
        # names on a disc: a volume / HFS catalog entry / carrier is called what it is called
        "name",
        "names",
        "volume",
        "carrier",
    ]
)
_KEEP_SUFFIXES = (
    "_id",
    "_ids",
    "_path",
    "_paths",
    "_file",
    "_files",
    "_dir",
    "_member",
    "_members",
    "_name",
    "_names",
)


def _keep_key(key: object) -> bool:
    return isinstance(key, str) and (key in _KEEP_KEYS or key.endswith(_KEEP_SUFFIXES))


def mask_personal_contacts_in(value: object) -> object:
    """:func:`mask_personal_contacts` over every string in a JSON-like value (dict/list/tuple),
    except under identifier / member-path keys (:data:`_KEEP_KEYS`)."""
    if isinstance(value, str):
        return mask_personal_contacts(value)
    if isinstance(value, dict):
        return {k: v if _keep_key(k) else mask_personal_contacts_in(v) for k, v in value.items()}
    if isinstance(value, list):
        return [mask_personal_contacts_in(v) for v in value]
    if isinstance(value, tuple):
        return tuple(mask_personal_contacts_in(v) for v in value)
    return value


_ANY_EMAIL = re.compile(r"[^\s()<>\[\]]*@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,24}")
_PHONE_STUB = re.compile(r"(?<![\w+])\+\d[\d \t./()-]*")
_MD_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
_WEB = re.compile(r"\b(?:https?://|www\.)\S+", re.IGNORECASE)
#: The tail of a date whose year was cut out as a © year (``2011-03-11`` -> ``-03-11``), ``-present``.
_DATE_REST = re.compile(r"(?:\b\d{4})?-\d{2}-\d{2}\b\.?|\s*-\s*present\b", re.IGNORECASE)


def identity_value(text: str) -> str:
    """A maker / publisher value with nothing but the name: no contact remnant (a masked or plain
    mail address, a phone number or its masked stub, a masked street), no link (a Markdown link, a
    URL), no leftover date fragment. A researcher deliverable names who made a work; how to reach a
    person is not part of it, not even masked (a photographer's ``m…@domain +491 …``)."""
    t = mask_personal_contacts(re.sub(r"[\x00-\x1f\x7f]", " ", str(text or "")))
    # a Markdown link keeps its text (``[Jane Doe](…)``) unless the text is an address itself
    t = _MD_LINK.sub(
        lambda m: "" if re.fullmatch(r"[\w.-]+\.[A-Za-z]{2,}/?", m.group(1)) else m.group(1), t
    )
    t = _WEB.sub("", t)
    t = _ANY_EMAIL.sub("", t)
    t = _PHONE_STUB.sub("", t)
    t = _DATE_REST.sub("", t.replace(_MASK, " "))
    t = re.sub(r"\(\s*\)|\[\s*\]", "", t)
    return " ".join(t.split()).strip(" ,;:.-\u2013")
