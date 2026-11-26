"""Tests for the Lingo (Adobe/Macromedia Director) tree-sitter grammar + its causal wiring.

Lingo is the ProjectorRays decompile output (``.ls``). tree-sitter-language-pack ships no Lingo
grammar, so it is loaded from the vendored ``tree_sitter_lingo`` wheel (``vendor/tree-sitter-lingo``,
built into the Docker image). When that grammar is absent (the slim check env installs no grammars),
every test here SKIPS — same degradation contract as the rest of the code-semantics layer.

The samples are hand-written but faithful to real decompiled idioms (Director net-art works use
``getNetText`` / ``postNetText`` / ``gotoNetPage``): handlers as event triggers, verb-first commands,
``go to movie``, ``&``-assembled URLs, ``case … of``, ``--`` comments.

Two façade entries are exercised: ``analyze_text`` (the per-language BEHAVIOUR analyzers ONLY, over
in-memory source) and ``causal_source`` (the UNIFIED post-decompile pass the pipeline's ``_causal_phase``
runs — for a decompiled tree it produces BOTH the behaviours AND the causal ENDPOINTS, stamped with
provenance). The behaviour mix must match across both; the endpoints only surface through the unified
``causal_source`` path (``analyze_text`` no longer runs the causal pass — that runs once, centrally).
"""

from __future__ import annotations

from collections import Counter

import pytest

from autopsy.readers.codesem import parse as P
from autopsy.readers.codesem.analyzers import causal
from autopsy.readers.codesem.facade import analyze_text, causal_source

pytestmark = pytest.mark.skipif(
    not P.availability("lingo")[0],
    reason="tree-sitter Lingo grammar not installed (vendored tree_sitter_lingo wheel absent)",
)

# ── a faithful decompiled behavior script: a search UI that reaches the net on click ──────────────
_BROWSER_LS = b"""-- BehaviorScript: google image search field (decompiled)
property pWhichCast
global gBrowserObject

on mouseUp me
  query = sprite(me.spriteNum).member.text
  url = "http://images.google.com/images?q=" & query & "&hl=en"
  gotoNetPage url
end

on doFetch me
  pNetID = getNetText("http://api.example.org/list.txt")
end

on exitFrame me
  go to movie "chapter2.dir"
end
"""


def _parse(src: bytes) -> P.ParsedSource:
    parsed = P.parse(src, "lingo")
    assert parsed is not None, "Lingo grammar failed to parse"
    return parsed


def _all_types(parsed: P.ParsedSource) -> set[str]:
    out: set[str] = set()
    stack = [parsed.root]
    while stack:
        n = stack.pop()
        out.add(n.type)
        stack.extend(n.children)
    return out


# ── grammar-level ────────────────────────────────────────────────────────────────────────────────
def test_parses_without_error_nodes() -> None:
    parsed = _parse(_BROWSER_LS)
    assert not parsed.tree.root_node.has_error


def test_handler_is_a_function_node_with_name() -> None:
    """`on mouseUp me` → a `handler` node whose `name` field is the event — the trigger anchor."""
    parsed = _parse(_BROWSER_LS)
    handlers = P.descendants(parsed.root, {"handler"})
    names = {parsed.text(h.child_by_field_name("name")).strip() for h in handlers}
    assert names == {"mouseUp", "doFetch", "exitFrame"}


def test_net_verb_command_and_call_are_callees() -> None:
    """Both `gotoNetPage url` (command form) and `getNetText(...)` (paren call) expose the verb."""
    parsed = _parse(_BROWSER_LS)
    commands = P.descendants(parsed.root, {"command"})
    cmd_names = {parsed.text(c.child_by_field_name("name")).strip() for c in commands}
    assert "gotoNetPage" in cmd_names
    calls = P.descendants(parsed.root, {"call"})
    call_fns = {parsed.text(c.child_by_field_name("function")).strip() for c in calls}
    assert "getNetText" in call_fns


def test_string_and_symbol_and_concat_present() -> None:
    parsed = _parse(_BROWSER_LS)
    types = _all_types(parsed)
    assert "string" in types  # URL literals
    assert "binary_expression" in types  # the & / && assembled URL
    assert "go_statement" in types  # go to movie


def test_comment_and_case_and_repeat() -> None:
    src = b"""on resolve me
  -- pick a value
  case pActive of
    #in:
      x = 1
    otherwise:
      pass
  end case
  repeat with i = 1 to the number of castMembers of castLib cst
    put i
  end repeat
end
"""
    parsed = _parse(src)
    # A `--` comment line must not break parsing. (The newline-terminator scanner absorbs standalone
    # comments into the terminator run rather than emitting a `comment` node — which is correct for the
    # causal pass: a commented-out URL must NOT become a seam.)
    assert not parsed.tree.root_node.has_error
    types = _all_types(parsed)
    assert {"case_statement", "case_label", "repeat_statement"} <= types


# ── causal (the end goal) ──────────────────────────────────────────────────────────────────────────
def _seams(
    src: bytes, member: str = "casts/Internal/BehaviorScript 4.ls"
) -> list[dict[str, object]]:
    parsed = _parse(src)
    return [dict(f.detail, _kind=f.kind) for f in causal(parsed, member)]


def test_causal_command_net_verb_seam() -> None:
    """`on mouseUp` → `gotoNetPage url` where url is an &-assembled http:// literal: the seam-first
    walk attributes the URL literal's assignment to the click handler."""
    seams = _seams(_BROWSER_LS)
    google = [s for s in seams if "images.google.com" in str(s.get("seam", ""))]
    assert google, f"no google seam found in {seams}"
    assert google[0]["trigger"] == "mouseUp"
    assert google[0]["host"] == "images.google.com"


def test_causal_paren_net_verb_mechanism_is_the_verb() -> None:
    """`getNetText("http://…")` → mechanism is the net verb, trigger is the enclosing handler."""
    seams = _seams(_BROWSER_LS)
    api = [s for s in seams if "api.example.org" in str(s.get("seam", ""))]
    assert api, f"no api seam found in {seams}"
    assert api[0]["mechanism"] == "getNetText"
    assert api[0]["trigger"] == "doFetch"
    assert api[0]["_kind"] == "fetch-mechanism"


def test_causal_go_to_movie_navigation() -> None:
    """`go to movie "chapter2.dir"` → mechanism `go`, trigger the enclosing `on exitFrame`."""
    seams = _seams(_BROWSER_LS)
    nav = [s for s in seams if s.get("seam") == "chapter2.dir"]
    assert nav, f"no go-to-movie seam found in {seams}"
    assert nav[0]["mechanism"] == "go"
    assert nav[0]["trigger"] == "exitFrame"


def test_causal_acceptance_trigger_mechanism_seam() -> None:
    """The ACCEPTANCE shape: a net-verb seam yields (trigger = enclosing `on <event>` handler,
    mechanism = the net verb, seam = the URL) through the real `causal_source` façade."""
    src = b"""on mouseUp me
  gotoNetPage "http://www.example.com/results.html"
end
"""
    findings = causal_source(
        "casts/Internal/BehaviorScript 4 - search.ls",
        src,
        source_kind="decompiled",
        decompiled_from="piece.dir",
        decompiled_runtime="director",
        decompiled_tool="projectorrays",
    )
    hits = [f for f in findings if f.detail.get("mechanism") == "gotoNetPage"]
    assert hits, f"no gotoNetPage finding in {[f.detail for f in findings]}"
    d = hits[0].detail
    assert d["trigger"] == "mouseUp"
    assert d["seam"] == "http://www.example.com/results.html"
    assert d["host"] == "www.example.com"
    assert d["source_kind"] == "decompiled"  # provenance rides through


# ── classic-Mac / DirectorCastRipper dialect (a classic-Mac corpus) ───────────────────────────────
def test_classic_mac_cr_and_nul_and_spaced_calls_and_end_signature() -> None:
    """A classic-Mac export: CR-only line endings, a trailing NUL, SPACED calls `f (a, b)`, a
    `set the X of Y = …` chained-LHS assignment, and an `end <name> me` signature. Normalisation
    (in ``parse``) + the spaced-call scanner + the `end` rule handle it with no ERROR nodes."""
    src = (
        b"on startMovie\r"
        b'  browserName "ArtApp:MS Internet 4.5:iexplore"\r'
        b"  openFile (gFileIO, bookPath, 1)\r"
        b"  set the fileName of newWindow = bookPath\r"
        b"end startMovie me\r\x00"
    )
    parsed = _parse(src)
    assert not parsed.tree.root_node.has_error


def test_causal_case_insensitive_net_verb_classic_mac_shape() -> None:
    """The classic-Mac acceptance: `on startMovie` + `goToNetPage "http://…"` (capital-T variant) →
    trigger=startMovie, mechanism=goToNetPage, seam=the URL. Case-insensitivity must survive the
    `_callee`/mechanism path, not just the lexer — the mechanism keeps the source spelling."""
    src = b'on startMovie\r  goToNetPage "http://www.theoldnet.com/"\rend\r\x00'
    findings = causal_source("Extracted Director files/x/1_8.ls", src, source_kind="decompiled")
    hits = [f for f in findings if str(f.detail.get("mechanism", "")).lower() == "gotonetpage"]
    assert hits, f"no goToNetPage finding in {[f.detail for f in findings]}"
    d = hits[0].detail
    assert d["mechanism"] == "goToNetPage"  # source spelling preserved
    assert d["trigger"] == "startMovie"
    assert d["seam"] == "http://www.theoldnet.com/"
    assert d["host"] == "www.theoldnet.com"


# ── per-language BEHAVIOUR parity (the query-first analyzers) ──────────────────────────────────────
# A realistic decompiled Lingo member: both syntaxes (verbose ``go to movie`` + paren ``go(marker())``),
# net-Lingo in command AND call form, computed + literal targets, interaction + lifecycle handlers,
# external/system reach-out, and media/sprite control.
LINGO_SRC = """on startMovie
  global gBase
  go to frame 1
  puppetTransition 51
  updateStage
end startMovie

on mouseUp me
  goToNetPage "http://dead.example.com/enter.html"
  go to movie "chapter2.dir"
end

on prepareMovie me
  set gNetID = getNetText(gBase & tPath)
  postNetText("http://api.example.org/log.asp", vars)
  go to "intro"
end

on checkState me
  if netDone(gNetID) then
    set pHTML = netTextResult(gNetID)
  end if
  set r = value("2 + 2")
  set fi = new(xtra "FileIO")
  open window "Palace"
  open "http://tracker.example.net/beacon.gif"
  do "beep 2"
end

on rollOver me
  sound playFile 1, "loop.aif"
  sprite(3).member = member "hilite"
  cursor 280
  play movie "credits.dir"
  go(marker("outro"))
  go next
end
"""

MEMBER = "internal:Movie Script 3.ls"

#: The behaviour mix the query-first analyzers extract from :data:`LINGO_SRC` (measured against the
#: deleted regex scanner before removal); reproduced exactly, category-for-category, over BOTH façade
#: entries. The ``new(xtra "FileIO")`` line contributes two external-call facts (the generic Xtra
#: instantiation + the FileIO disk-access capability) — derived structurally from the ``new(xtra …)``
#: literal, not a bare ``FileIO`` word match.
GOLDEN_BEHAVIOR_MIX: dict[str, int] = {
    "net-navigation": 6,
    "score-navigation": 6,
    # ``interaction`` = 2 bare handler facts (``handlers()``: on mouseUp / on rollOver) + 7 JOINED
    # facts (``interactions()``: each input handler wired to the nav/media effect its body drives —
    # mouseUp→go movie, rollOver→{go outro, go next, play credits, sound, cursor, sprite-swap}). The
    # network effect (goToNetPage) is excluded from the join (the causal pass owns its trigger).
    "interaction": 9,
    "lifecycle": 2,
    "external-call": 5,
    "media-control": 5,
}


def _unified(src: str, member: str = MEMBER) -> list:
    """Drive the REAL post-decompile path: ``causal_source`` over a decompiled member runs the
    per-language BEHAVIOUR analyzers AND the causal ENDPOINT pass, with provenance stamped."""
    return causal_source(member, src.encode(), source_kind="decompiled")


def _behaviors(findings: list) -> Counter:
    """``Counter`` of ``behavior_kind`` over the Lingo behaviour categories only (excludes the generic
    ``causal`` pass's own facts like a ``navigation`` seam)."""
    return Counter(
        f.detail.get("behavior_kind", "")
        for f in findings
        if getattr(f, "kind", "") == "behavior"
        and f.detail.get("behavior_kind") in GOLDEN_BEHAVIOR_MIX
    )


def _summaries(findings: list, behavior_kind: str) -> set[str]:
    return {
        f.summary
        for f in findings
        if getattr(f, "kind", "") == "behavior" and f.detail.get("behavior_kind") == behavior_kind
    }


def _refs(findings: list, behavior_kind: str) -> set[str]:
    return {
        str(f.detail.get("ref", ""))
        for f in findings
        if getattr(f, "kind", "") == "behavior"
        and f.detail.get("behavior_kind") == behavior_kind
        and f.detail.get("ref")
    }


def _hosts(findings: list) -> set[str]:
    """Every host surfaced ANYWHERE — as a ``fetch-mechanism`` (causal) or a net-navigation detail."""
    return {str(f.detail.get("host")) for f in findings if f.detail.get("host")}


def test_behavior_mix_matches_over_both_facade_entries() -> None:
    """The behaviour mix is identical whether reached via ``analyze_text`` (analyzers only) or the
    unified ``causal_source`` decompiled path — the analyzers are the one source of behaviours."""
    assert dict(_behaviors(analyze_text(LINGO_SRC, "lingo", MEMBER))) == GOLDEN_BEHAVIOR_MIX
    assert dict(_behaviors(_unified(LINGO_SRC))) == GOLDEN_BEHAVIOR_MIX


def test_unified_path_emits_behaviours_endpoints_and_provenance() -> None:
    """The load-bearing invariant of the fold-in: for a DECOMPILED tree, ``causal_source`` produces
    the per-language BEHAVIOURS (net-navigation) AND the causal ENDPOINTS (fetch-mechanism) — and every
    finding carries ``source_kind='decompiled'`` provenance. This is the path ``_causal_phase`` runs."""
    out = _unified(LINGO_SRC)
    assert any(
        f.kind == "behavior" and f.detail.get("behavior_kind") == "net-navigation" for f in out
    )
    assert any(f.kind == "fetch-mechanism" for f in out)  # causal endpoint co-exists (not deduped)
    assert out and all(f.detail.get("source_kind") == "decompiled" for f in out)


def test_net_lingo_verbs_and_endpoints() -> None:
    """Every net-Lingo verb (command + call form) becomes a ``net-navigation`` behaviour; the literal
    URLs are surfaced as hosts; a computed target is kept (behaviour, not dropped)."""
    new = _unified(LINGO_SRC)
    net = _summaries(new, "net-navigation")
    joined = " || ".join(net)
    for verb in ("goToNetPage", "getNetText", "postNetText", "netDone", "netTextResult"):
        assert verb in joined, verb
    assert any("open" in s and "tracker.example.net" in s for s in net)
    # a computed-target verb is a behaviour with no host, NOT dropped
    assert any("computed at runtime" in s for s in net)
    # hosts are surfaced (causal endpoint for the command/call-form verbs + net-nav detail for open-URL)
    hosts = _hosts(new)
    assert {"dead.example.com", "api.example.org", "tracker.example.net"} <= hosts
    # causal owns the endpoint AND the behaviour is emitted — a hosted verb is NOT deduped away
    assert any(f.kind == "fetch-mechanism" for f in new)
    assert any(
        f.kind == "behavior"
        and f.detail.get("behavior_kind") == "net-navigation"
        and f.detail.get("host") == "dead.example.com"
        for f in new
    )


def test_score_navigation_refs() -> None:
    """``go``/``play`` in both syntaxes → ``score-navigation``; named movie/marker ride in ``ref``."""
    new = _unified(LINGO_SRC)
    score = _summaries(new, "score-navigation")
    joined = " || ".join(score)
    assert any('movie "chapter2.dir"' in s for s in score)  # verbose go to movie
    assert any('movie "credits.dir"' in s for s in score)  # play movie
    assert any('marker "intro"' in s for s in score)  # go to "label"
    assert any('marker "outro"' in s for s in score)  # paren go(marker())
    assert "score navigation: go next" in joined
    assert any("frame 1" in s for s in score)
    # named movie/marker targets are resolved into detail['ref'] for the cross-module linker
    assert {"chapter2.dir", "credits.dir", "intro", "outro"} <= _refs(new, "score-navigation")


def test_handlers_interaction_vs_lifecycle() -> None:
    """``on <event>`` handlers split into interaction (input) vs lifecycle (movie/frame)."""
    new = _unified(LINGO_SRC)
    inter = _summaries(new, "interaction")
    life = _summaries(new, "lifecycle")
    assert any("mouseUp" in s for s in inter)
    assert any("rollOver" in s for s in inter)
    assert any("startMovie" in s for s in life)
    assert any("prepareMovie" in s for s in life)
    assert not (inter & life)  # a handler is not both


def test_external_and_media() -> None:
    """External/system reach-out + media/sprite control are recovered."""
    new = _unified(LINGO_SRC)
    ext = " || ".join(_summaries(new, "external-call"))
    media = " || ".join(_summaries(new, "media-control"))
    assert "value" in ext  # value(…) runtime eval
    assert "FileIO" in ext  # new(xtra "FileIO") system Xtra
    assert "open window" in ext
    assert "do" in ext  # do (runtime Lingo eval)
    assert "puppetTransition" in media
    assert "sound playFile" in media
    assert "sprite" in media and "member" in media  # sprite(…).member = swap
    assert "cursor" in media


def test_blank_source_no_findings() -> None:
    """Empty / whitespace source yields nothing (degrades, never raises)."""
    assert analyze_text("", "lingo", MEMBER) == []
    assert analyze_text("   \n  \n", "lingo", MEMBER) == []


# ── the interaction map: input handler -> the effect its body drives ───────────────────────────────
_INTERACT_LS = """on mouseUp me
  go to frame 20
  puppetSound 1, "hiss.aif"
end

on keyDown me
  fileObj = new(xtra "FileIO")
end

on rollOver me
  -- a hover with no effect: pure noise, must NOT map
end

on enterFrame me
  go to frame 5
end
"""


def _interactions(findings: list) -> set:
    return {
        (str(f.detail.get("input_event")), str(f.detail.get("effect_kind")))
        for f in findings
        if getattr(f, "kind", "") == "behavior" and f.detail.get("behavior_kind") == "interaction"
    }


def test_interactions_wire_input_events_to_nav_media_state() -> None:
    """``interactions()`` joins each input handler to what its body DOES: click -> go-to-frame + sound,
    key -> FileIO. A hover doing nothing and a lifecycle (enterFrame) handler produce no interaction."""
    findings = analyze_text(_INTERACT_LS, "lingo", "WORK")
    pairs = _interactions(findings)
    assert ("mouseUp", "navigation") in pairs
    assert ("mouseUp", "media") in pairs
    assert ("keyDown", "state") in pairs
    # rollOver drives nothing -> dropped; enterFrame is lifecycle -> never an interaction
    assert not any(ev == "rollOver" for ev, _ in pairs)
    assert not any(ev == "enterFrame" for ev, _ in pairs)


def test_interactions_exclude_network_causal_owns_it() -> None:
    """A click that fetches the net is NOT emitted as an interaction here — the seam-first causal pass
    already carries that trigger, so the sink wires it; emitting here too would double-count."""
    src = 'on mouseUp me\n  gotoNetPage "http://x.example/y"\nend\n'
    pairs = _interactions(analyze_text(src, "lingo", "WORK"))
    assert not any(ek == "network" for _, ek in pairs)


def test_only_a_computed_target_reads_as_a_computed_endpoint() -> None:
    """getNetText(gBase & x) computes its address; getNetText("data.txt") reads a file beside the
    movie and netDone() only asks for a state — neither is an address computed at run time."""
    src = """on go
  getNetText(gBase & field "url")
  getNetText("data.txt")
  if netDone() then put netTextResult()
end go
"""
    net = _summaries(_unified(src), "net-navigation")
    computed = {s for s in net if "computed at runtime" in s}
    assert computed == {"net navigation: getNetText (endpoint computed at runtime)"}
    assert any("data.txt" in s and "relative target" in s for s in net)
