"""Shared network-behaviour probe — hunt basic network OPERATIONS, hand the code to the LLM.

Every runtime has a small vocabulary of "this reaches the network" primitives: Lingo's ``net*``
handlers, Java's ``java.net`` sockets / ``URL.openConnection``, .NET's ``HttpClient``/``Socket``,
native ``socket()``/``connect()``/``WSAStartup``. Any deep reader that recovers a runtime's strings
or decompiled source can hunt these — so this lives HERE, shared, instead of being re-implemented (or
worse, hardcoded to specific hosts) per reader.

The contract is deliberately split so we never over-fit to known artworks:
  * DETERMINISTIC (this module): find the network-operation call sites and lift the SURROUNDING CODE
    BLOCK around each — generic patterns only, no hostnames, no per-work rules.
  * JUDGMENT (the LLM, via ``reason``): read those blocks and decide what the work actually does with
    the network — which endpoints are the artwork's own vs library/runtime boilerplate, whether a URL
    is a literal or built at runtime, and the likely purpose. That's interpretation, not pattern-match.

Pure-Python, stdlib only. Never raises (callers wrap, but the functions are defensive anyway)."""

from __future__ import annotations

import re

#: Basic network-operation call patterns per runtime family. GENERIC primitives only — the vocabulary
#: of "reaches the network", NOT any specific host/URL/artwork. Extend a runtime's tuple as new
#: primitives surface; never add a hostname here.
NET_CALL_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    # Lingo (Director/Shockwave): the net-Lingo verbs + the ``net*`` function convention + the
    # Shockwave Multiuser Server Xtra client<->server messaging surface.
    "lingo": (
        re.compile(r"\bnet[A-Za-z]\w*\s*\(", re.IGNORECASE),  # netTextResult(, netDone(, netError(…
        re.compile(
            r"\b(?:getNetText|gotoNetPage|postNetText|preloadNetThing|downloadNetThing|"
            r"getLatestNetID|getStreamStatus|netTextResult|netDone|netError|netAbort|"
            r"netStatus|netMIME|tcpConnect|openNetPage)\b",
            re.IGNORECASE,
        ),
        # Multiuser Xtra (TCP client/server): connect + send/receive message handlers.
        re.compile(
            r"\b(?:connectToNetServer|sendNetMessage|getNetMessage|setNetMessageHandler|"
            r"getNetAddressCookie|getNetErrorString|getNetOutgoingBytes|setNetBufferLimits|"
            r"getNumberWaitingNetMessages|getPeerConnectionList|waitForNetConnection|"
            r"MultiuserXtra)\b",
            re.IGNORECASE,
        ),
    ),
    # Flash / ActionScript (AS2 + AS3): flash.net URL/socket/streaming classes + the verbs.
    "flash": (
        re.compile(
            r"\b(?:URLLoader|URLStream|URLRequest|URLRequestHeader|URLVariables|"
            r"NetConnection|NetStream|NetGroup|Socket|XMLSocket|SecureSocket|DatagramSocket|"
            r"ServerSocket|LocalConnection|Loader)\b"
        ),
        re.compile(
            r"\b(?:navigateToURL|sendToURL|loadPolicyFile|"
            r"loadVariables(?:Num)?|loadMovie(?:Num)?|getURL|sendAndLoad)\s*\(",
            re.IGNORECASE,
        ),
        re.compile(r"\bflash\.net\.\w+"),
    ),
    # Browser JavaScript: XHR/fetch/WebSocket/beacon/EventSource/WebRTC + jQuery/axios helpers.
    "javascript": (
        re.compile(
            r"\b(?:XMLHttpRequest|WebSocket|EventSource|RTCPeerConnection|RTCDataChannel)\b"
        ),
        re.compile(
            r"\bfetch\s*\(|\bimportScripts\s*\(|\bimport\s*\("
        ),  # fetch, worker scripts, dyn import
        re.compile(r"\bnavigator\.sendBeacon\b|\bnew\s+Image\b"),  # beacon + new Image().src trick
        re.compile(
            r"\baxios\b|\$\.(?:ajax|get|post|getJSON|getScript|load)\b|"
            r"\bjQuery\.(?:ajax|get|post|getJSON)\b"
        ),
    ),
    # Java: java.net sockets + URL streams + modern HttpClient + OkHttp / Apache HttpClient.
    "java": (
        re.compile(r"\bjava\.net\.\w+|\bjava\.net\.http\b"),
        re.compile(
            r"\b(?:Socket|ServerSocket|DatagramSocket|MulticastSocket|SocketChannel|"
            r"ServerSocketChannel|InetAddress|HttpURLConnection|URLConnection|HttpClient|"
            r"HttpRequest|HttpResponse|DatagramPacket|WebSocket)\b"
        ),
        re.compile(r"\bnew\s+URL\s*\(|\.openConnection\s*\(|\.openStream\s*\("),
        # OkHttp + Apache HttpComponents tokens.
        re.compile(
            r"\bOkHttpClient\b|\bokhttp3?\b|\borg\.apache\.http\w*|\bHttpGet\b|\bHttpPost\b|"
            r"\bDefaultHttpClient\b|\bCloseableHttpClient\b"
        ),
    ),
    # .NET / CLR.
    "dotnet": (
        re.compile(
            r"\b(?:HttpClient|WebClient|HttpWebRequest|FtpWebRequest|WebRequest|TcpClient|"
            r"TcpListener|UdpClient|Socket|Dns|ClientWebSocket|WebSocket|HttpListener|"
            r"SmtpClient|NetworkStream|RestClient)\b"
        ),
        re.compile(
            r"\bnew\s+Uri\s*\(|\.(?:DownloadString|DownloadData|DownloadFile|OpenRead|GetAsync|"
            r"PostAsync|PutAsync|DeleteAsync|SendAsync|UploadString|UploadData|GetStringAsync|"
            r"GetStreamAsync)\s*\("
        ),
    ),
    # Native (PE/ELF/Mach-O): BSD/WinSock sockets, WinINet/WinHTTP, libcurl, classic-Mac
    # OpenTransport + URL Access Manager.
    "native": (
        re.compile(
            r"\b(?:socket|connect|closesocket|"
            r"gethostbyname|gethostbyaddr|getaddrinfo|getpeername|"
            r"inet_addr|inet_aton|inet_ntoa|inet_pton|recv|recvfrom|sendto|"
            r"WSAStartup|WSACleanup|WSASocket\w*|WSAConnect|WSARecv|WSASend|WSAGetLastError|"
            r"ws2_32|wsock32)\b"
        ),
        re.compile(
            r"\b(?:InternetOpen\w*|InternetConnect\w*|InternetReadFile|InternetOpenUrl\w*|"
            r"HttpOpenRequest\w*|HttpSendRequest\w*|URLDownloadToFile\w*|FtpOpenFile\w*|"
            r"WinHttpOpen|WinHttpConnect|WinHttpOpenRequest|WinHttpSendRequest)\b"
        ),
        re.compile(r"\bcurl_(?:easy|multi|global|share|slist)_\w+"),  # libcurl
        re.compile(
            r"\b(?:OTOpenEndpoint\w*|OTConnect|OTRcvConnect|OTSnd\w*|OTRcv\w*|OTBind|"
            r"OTInet\w+|InitOpenTransport\w*|"
            r"URLSimpleDownload|URLDownload|URLOpen|URLGetURL|URLAccess)\b"
        ),
    ),
    # Python (PyInstaller/py2exe-frozen art): stdlib + common third-party HTTP/socket libs.
    "python": (
        re.compile(
            r"\b(?:urllib\.request|urllib2|urllib|http\.client|httplib|"
            r"ftplib|smtplib|poplib|imaplib|xmlrpc\.client)\b"
        ),
        re.compile(r"\b(?:requests|aiohttp|httpx|urllib3|websocket|websockets)\.\w+"),
        re.compile(r"\bsocket\.\w+|\burlopen\s*\(|\burlretrieve\s*\("),
    ),
    # HyperTalk (HyperCard): net verbs + the network XCMD/XFCN externals a stack drives.
    "hypertalk": (
        re.compile(r"\bgo\s+to\s+url\b|\bopen\s+location\b|\btell\s+application\b", re.IGNORECASE),
        re.compile(
            r"\b(?:URLDownLoad|FTP(?:Get|Put|Upload|Download)?|MacTCP|TCP\w*|OpenURL|"
            r"WebBrowse|InternetConfig|NetOpen|SocketOpen|Fetch)\b",
            re.IGNORECASE,
        ),
    ),
}

#: Fallback family that always applies — a bare URL/host scheme is itself a network signal.
_GENERIC_URL = re.compile(r"\b[a-z][a-z0-9+.\-]{1,15}://", re.IGNORECASE)

_MAX_BLOCKS = 20
_MAX_BLOCK_LEN = 600


def _printable(s: str) -> str:
    """Collapse a slice to a single readable line (drop control bytes, squeeze whitespace)."""
    cleaned = "".join(c if 32 <= ord(c) < 127 else " " for c in s)
    return re.sub(r"\s{2,}", " ", cleaned).strip()


#: Line separators: ``\n`` (Unix), ``\r`` (classic Mac — Director/Lingo!), and CR/LF.
_EOL = "\r\n"


def _find_eol(text: str, pos: int, *, reverse: bool) -> int:
    """Index of the nearest line separator (either side of ``pos``); -1 / len(text) at the edges."""
    if reverse:
        return max(text.rfind("\r", 0, pos), text.rfind("\n", 0, pos))
    hits = [i for i in (text.find("\r", pos), text.find("\n", pos)) if i != -1]
    return min(hits) if hits else -1


def _printable_run(text: str, start: int, end: int) -> str:
    """The maximal run of printable bytes containing ``text[start:end]`` (bounded).

    Source embedded between binary chunks (an uncompressed Director cast, a decompiled blob with no
    line structure) has no lines to walk — but the readable statement IS a contiguous printable run.
    Isolating that run gives the LLM the actual code instead of a binary byte-window."""
    lo = start
    while lo > 0 and lo > start - _MAX_BLOCK_LEN and 9 <= ord(text[lo - 1]) < 127:
        lo -= 1
    hi = end
    while hi < len(text) and hi < end + _MAX_BLOCK_LEN and 9 <= ord(text[hi]) < 127:
        hi += 1
    return text[lo:hi]


def _block_around(text: str, start: int, end: int, *, radius_lines: int) -> str:
    """The code block around ``text[start:end]``: the enclosing lines within ``radius_lines`` either
    side, honouring ``\\r`` (classic-Mac/Lingo), ``\\n`` and CR/LF. When there is no line structure
    (source embedded in binary), fall back to the maximal printable RUN so the block is real code, not
    binary noise.
    """
    line_start = _find_eol(text, start, reverse=True)
    for _ in range(radius_lines):
        prev = _find_eol(text, max(line_start, 0), reverse=True) if line_start > 0 else -1
        if prev == -1 or prev >= line_start:
            line_start = prev if prev != -1 else -1
            break
        line_start = prev
    line_end = end
    for _ in range(radius_lines):
        nxt = _find_eol(text, line_end + 1, reverse=False)
        if nxt == -1:
            line_end = len(text)
            break
        line_end = nxt
    block = text[line_start + 1 : line_end]
    # Fall back to the maximal printable RUN when the line-based block is not real text: either it has
    # no line structure, OR it's mostly non-printable — binary casts have STRAY \r/\n bytes that forge
    # false "lines", so a line span can be pure binary noise while the actual URL literal sits in a
    # clean printable run right at the match (this is what was hiding a Director-projector work's endpoint).
    printable_ratio = (sum(32 <= ord(c) < 127 for c in block) / len(block)) if block else 0.0
    if sum(c in _EOL for c in block) < 1 or printable_ratio < 0.8:
        block = _printable_run(text, start, end)
    return _printable(block)[:_MAX_BLOCK_LEN]


def find_net_call_blocks(text: str, runtime: str, *, radius_lines: int = 6) -> list[dict[str, str]]:
    """Find basic network-operation call sites for ``runtime`` and lift the surrounding code block.

    Returns ``[{call, block}]`` — the matched primitive + the code around it — deduped and capped.
    GENERIC: driven by ``NET_CALL_PATTERNS`` (network primitives), never by hostnames or a work's
    specifics. Empty list when the text shows no network operations. The blocks are the evidence a
    caller hands to the LLM for judgment; this function makes NO judgment itself.
    """
    if not text:
        return []
    patterns = [*NET_CALL_PATTERNS.get(runtime, ()), _GENERIC_URL]
    seen_blocks: set[str] = set()
    blocks: list[dict[str, str]] = []
    hits = sorted((m for p in patterns for m in p.finditer(text)), key=lambda m: m.start())
    for m in hits:
        if len(blocks) >= _MAX_BLOCKS:
            break
        block = _block_around(text, m.start(), m.end(), radius_lines=radius_lines)
        if not block:
            continue
        # Dedup by block CONTENT, not proximity: in a compiled/afterburned cast the URL literals are
        # packed together in the string pool, so a proximity dedup would suppress every literal after
        # the first (losing the real endpoint behind a placeholder). Distinct strings each survive.
        key = block[:120]
        if key in seen_blocks:
            continue
        seen_blocks.add(key)
        blocks.append({"call": _printable(m.group())[:80], "block": block})
    return blocks


#: Normalize a block for cross-source dedup: drop bytecode offsets/digits + collapse whitespace so
#: the same site as .ls source / .lasm disasm / embedded-in-movie copy collapses to one key.
_NORM_KEY = re.compile(r"[\s\d]+")


def indicator_lines(
    sources: list[tuple[str, str]], runtime: str = "", *, max_lines: int = 400
) -> list[dict[str, str]]:
    """ONE compact line per network-indicator site — the matched literal + WHERE (file:offset).

    The lead-format that puts the literal IN the prompt instead of a fat context block: a scheme URL
    or net verb shows up as its own short line (``source @offset: …matched line…``), so the agent
    SEES ``http://www.example.ac.jp`` directly and can decide whether to ``read_slice`` for the
    surrounding code — no block starves another (68 one-liners are cheaper than 12 blocks). Round-
    robin across sources for fairness; deduped by normalized snippet so .ls/.lasm/embedded copies of
    one site collapse. NO interpretation — just the indicator + a pointer."""
    patterns = [*NET_CALL_PATTERNS.get(runtime, ()), _GENERIC_URL]
    per_source: list[tuple[str, list[dict[str, str]]]] = []
    for name, text in sources:
        rows: list[dict[str, str]] = []
        for pos in sorted({m.start() for p in patterns for m in p.finditer(text)}):
            # the one printable line around the match (bounded), collapsed to a single line
            snippet = _printable(_printable_run(text, pos, pos + 8))[:_MAX_BLOCK_LEN]
            rows.append({"source": name.rsplit("/", 1)[-1], "offset": str(pos), "line": snippet})
        per_source.append((name, rows))
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    depth = 0
    while len(out) < max_lines and any(depth < len(r) for _, r in per_source):
        for _name, rows in per_source:
            if len(out) >= max_lines:
                break
            if depth < len(rows):
                row = rows[depth]
                key = _NORM_KEY.sub("", row["line"]).lower()[:120]
                if key and key not in seen:
                    seen.add(key)
                    out.append(row)
        depth += 1
    return out


def find_net_blocks_fair(
    sources: list[tuple[str, str]], runtime: str, *, total_cap: int = _MAX_BLOCKS
) -> list[dict[str, str]]:
    """Hunt net-operation blocks across MANY named sources with a STARVATION-PROOF budget.

    A flat cap over a concatenated corpus lets whichever source is scanned first eat the whole
    budget — e.g. a redundant ``.lasm`` bytecode dump's repeated ``http://`` code-literals bury a
    real seed URL sitting in a sibling data file (live run). This is NOT an artwork
    quirk: any bundle where one member is noisier than another hits it. So allocate the budget
    ROUND-ROBIN — one block from every source, then a second from every source, … — until the cap.
    Every source is represented before any source gets seconds; no member can starve another,
    whatever the file order or per-file match count. Blocks carry their ``source`` for the agent.
    """
    per_source = [(name, find_net_call_blocks(text, runtime)) for name, text in sources]
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    depth = 0
    while len(out) < total_cap and any(depth < len(b) for _, b in per_source):
        for name, blocks in per_source:
            if len(out) >= total_cap:
                break
            if depth < len(blocks):
                blk = blocks[depth]
                # Dedup ACROSS sources by NORMALIZED content: the same logical site recurs as .ls
                # source, .lasm bytecode disassembly (differing only by ``[NNN]`` offsets), and the
                # copy embedded in the reconstructed movie — each would otherwise burn a slot and
                # starve the distinct hits. Strip digits + collapse whitespace so one site = one slot.
                key = _NORM_KEY.sub("", blk["block"]).lower()[:160]
                if key not in seen:
                    seen.add(key)
                    # scrub lone surrogates (Shift-JIS/classic-Mac names) — model-bound + dumped
                    src = re.sub(r"[\ud800-\udfff]", "�", name.rsplit("/", 1)[-1])
                    out.append({**blk, "source": src})
        depth += 1
    return out


def count_indicators(text: str, runtime: str) -> tuple[int, list[str]]:
    """Count EVERY network-indicator hit in ``text`` and list the distinct indicator tokens.

    The deterministic layer does NOT interpret — it only enumerates where the network signals ARE, so
    the agent can be MANDATED to examine every one (a fancy DNS trick / obfuscated host / multi-pass
    constructed URL is the agent's to resolve, never ours). Returns ``(total_hits, sorted distinct
    matched tokens)`` — uncapped: a miss can mean an unrestorable work, so nothing is dropped."""
    if not text:
        return 0, []
    patterns = [*NET_CALL_PATTERNS.get(runtime, ()), _GENERIC_URL]
    tokens: dict[str, int] = {}
    total = 0
    for p in patterns:
        for m in p.finditer(text):
            total += 1
            tok = _printable(m.group())[:40].lower()
            tokens[tok] = tokens.get(tok, 0) + 1
    return total, sorted(tokens)


def has_net_signal(text: str, runtime: str) -> bool:
    """Cheap yes/no: does ``text`` show ANY network operation for ``runtime`` (or a bare URL)?"""
    if not text:
        return False
    return any(p.search(text) for p in (*NET_CALL_PATTERNS.get(runtime, ()), _GENERIC_URL))


def net_blocks_finding(member: str, runtime: str, text: str, *, source_tool: str):
    """Convenience: hunt ``text`` for ``runtime`` net operations and, if any, return ONE neutral
    ``needs_llm_opinion`` Finding carrying the code blocks — the shape ``opine_network`` consumes.

    Returns ``None`` when there is no network signal, so a caller can ``if f: findings.append(f)``.
    Centralises the finding shape so every reader (director/flash/java/dotnet/unity/hypercard/…) wires
    the SAME way — the deterministic tool extracts, the LLM judges. No hostnames/URLs are parsed here.
    """
    from autopsy.domain.model import Confidence, Finding, Layer  # reason→domain (lazy, charter-ok)

    blocks = find_net_call_blocks(text or "", runtime)
    if not blocks:
        return None
    return Finding(
        kind="dependency",
        layer=Layer.NETWORK,
        summary=(
            f"{member.rsplit('/', 1)[-1]}: network-active ({runtime}) — {len(blocks)} "
            f"net-operation site(s) (endpoints need LLM interpretation)"
        ),
        detail={
            "signal": "capability",
            "identified": f"{runtime} net access",
            "reaches_network": True,
            "runtime": runtime,
            "net_call_blocks": blocks,  # the LLM reads THESE and extracts endpoints itself
            "needs_llm_opinion": True,
        },
        evidence=f"net_probe hunt ({runtime})",
        source_tool=source_tool,
        confidence=Confidence.MEDIUM,
        target_path=member,
    )


__all__ = [
    "NET_CALL_PATTERNS",
    "count_indicators",
    "find_net_blocks_fair",
    "find_net_call_blocks",
    "has_net_signal",
    "indicator_lines",
    "net_blocks_finding",
]
