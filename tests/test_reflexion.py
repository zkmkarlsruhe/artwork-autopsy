"""The independent reflexion grader — the EVAL half of the actionable-unknown loop.

A fake OpenAI-compatible client is injected so the tests never touch the network. The grader must
degrade to a stable ``ungraded`` record on any gateway failure and normalise the escalation."""

from __future__ import annotations

import json
from types import SimpleNamespace

from autopsy.ai import reflexion
from autopsy.config import Settings


class _FakeClient:
    """Returns a canned completion (or raises). Same seam as the llm_judge tests."""

    def __init__(self, content: str = "", *, raises: bool = False) -> None:
        self._content = content
        self._raises = raises
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **_kwargs):
        if self._raises:
            raise RuntimeError("gateway down")
        msg = SimpleNamespace(content=self._content)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)])


class _SeqClient:
    """Returns a SEQUENCE of canned completions — one per successive call (last one repeats).

    Lets a test script the grade→re-characterise→re-grade escalation dance."""

    def __init__(self, *replies: str) -> None:
        self._replies = list(replies)
        self._i = 0
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **_kwargs):
        reply = self._replies[min(self._i, len(self._replies) - 1)]
        self._i += 1
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=reply))])


def _reply(**grade) -> str:
    return f"```json\n{json.dumps(grade)}\n```"


_SOUND = {
    "verdict": "sound",
    "convergences": ["fetches the URL via LWP::Simple, as the contract says"],
    "divergences": [],
    "absences": [],
    "escalate": "none",
    "reason": "the source backs the load-bearing claim",
}


def test_grade_returns_the_verdict() -> None:
    contract = {"url": "eden-src/gettext.pl", "purpose": "proxy that fetches a URL"}
    out = reflexion.grade_characterization(
        contract,
        "use LWP::Simple; my $c = get($url);",
        Settings(),
        client=_FakeClient(_reply(**_SOUND)),
    )
    assert out is not None
    assert out["verdict"] == "sound"
    assert out["escalate"] == "none"


def test_unknown_escalation_defaults_to_human() -> None:
    grade = {**_SOUND, "verdict": "wrong", "escalate": "reboot-the-universe"}
    out = reflexion.grade_characterization(
        {"url": "x.pl"}, "src", Settings(), client=_FakeClient(_reply(**grade))
    )
    assert out is not None
    assert out["escalate"] == "needs-human"  # unrecognised → the conservator, not silently dropped


def test_grade_degrades_to_none_on_gateway_failure() -> None:
    out = reflexion.grade_characterization(
        {"url": "x.pl"}, "src", Settings(), client=_FakeClient(raises=True)
    )
    assert out is None


def test_grade_recorded_maps_every_contract_and_survives_a_bad_reader() -> None:
    contracts = [{"url": "a.pl"}, {"url": "b.pl"}]

    def source_for(target: str) -> str:
        if target == "b.pl":
            raise OSError("unreadable member")  # a bad reader must not sink the eval
        return "use LWP::Simple;"

    out = reflexion.grade_recorded(
        contracts, Settings(), source_for, client=_FakeClient(_reply(**_SOUND))
    )
    assert [r["target"] for r in out] == ["a.pl", "b.pl"]
    assert all(
        r["grade"]["verdict"] == "sound" for r in out
    )  # b.pl graded with empty source, not skipped


def test_grade_recorded_marks_ungraded_when_judge_degrades() -> None:
    out = reflexion.grade_recorded(
        [{"url": "a.pl"}], Settings(), lambda _t: "src", client=_FakeClient(raises=True)
    )
    assert out[0]["grade"] == {"verdict": "ungraded"}


# --- the findings-based driver: eval_recorded_contracts -------------------------------------------

from autopsy.domain.model import Confidence, Finding, Layer, Workspace, WorkspaceRoot  # noqa: E402


def _contract_finding(url: str, **detail) -> Finding:
    return Finding(
        kind="dead-link",
        layer=Layer.NETWORK,
        summary=f"endpoint {url}",
        detail={"url": url, **detail},
        evidence="analyst",
        source_tool="investigate/zkm/gemini-pro",
        confidence=Confidence.MEDIUM,
        target_path=url,
    )


def _kb(*findings: Finding) -> SimpleNamespace:
    return SimpleNamespace(findings=list(findings))


def test_eval_grades_only_analyst_contracts_not_bare_deadlinks(tmp_path) -> None:
    (tmp_path / "gettext.pl").write_text("use LWP::Simple; my $c = get($url);")
    ws = Workspace(roots=[WorkspaceRoot(label="unpacked", path=str(tmp_path))])
    kb = _kb(
        _contract_finding(
            "eden-src/gettext.pl", purpose="proxy that fetches a URL", revival="reimplement"
        ),
        # a bare deterministic dead-link (no contract fields) → NOT graded
        Finding(
            kind="dead-link",
            layer=Layer.NETWORK,
            summary="raw url",
            detail={"url": "http://x.com"},
            evidence="regex",
            source_tool="flash-deep-read",
            confidence=Confidence.LOW,
        ),
    )
    out = reflexion.eval_recorded_contracts(
        kb, ws, Settings(), client=_FakeClient(_reply(**_SOUND))
    )
    assert len(out) == 1  # only the analyst contract, not the bare dead-link
    f = out[0]
    assert f.kind == "characterization_eval"
    assert f.detail["verdict"] == "sound"
    assert f.target_path == "eden-src/gettext.pl"
    assert f.confidence == Confidence.HIGH  # sound → high


def test_eval_skips_runtime_provisioning_endpoints(tmp_path) -> None:
    # a runtime Xtra auto-download (origin=runtime) is not an actionable unknown to revive — skipped,
    # like the network-scope gate; only the artwork/unknown endpoint is graded.
    ws = Workspace(roots=[WorkspaceRoot(label="unpacked", path=str(tmp_path))])
    kb = _kb(
        _contract_finding(
            "http://dl.rt/xtras/Sound", purpose="runtime Xtra download", origin="runtime"
        ),
        _contract_finding("http://4rl3.co/x", purpose="unknown backend", origin="unknown"),
    )
    out = reflexion.eval_recorded_contracts(
        kb, ws, Settings(), client=_FakeClient(_reply(**_SOUND))
    )
    assert [f.target_path for f in out] == ["http://4rl3.co/x"]  # runtime one skipped


def test_eval_reads_the_bundled_source_by_basename(tmp_path) -> None:
    # source lives nested; the contract's url is a bundle-relative path → resolved + read
    nested = tmp_path / "eden-src"
    nested.mkdir()
    (nested / "gettext.pl").write_text("use LWP::Simple;")
    ws = Workspace(roots=[WorkspaceRoot(label="unpacked", path=str(tmp_path))])
    captured = {}

    class _Cap(_FakeClient):
        def _create(self, **kwargs):
            captured["prompt"] = kwargs["messages"][1]["content"]
            return super()._create(**kwargs)

    kb = _kb(_contract_finding("eden-src/gettext.pl", purpose="proxy"))
    reflexion.eval_recorded_contracts(kb, ws, Settings(), client=_Cap(_reply(**_SOUND)))
    assert "LWP::Simple" in captured["prompt"]  # the bundled source reached the grader


def test_read_bundle_source_finds_the_callsite_of_a_url(tmp_path) -> None:
    # a URL endpoint has no source of its own; the call-site is a bundled member that CONTAINS it.
    # a compiled (NUL-bearing) member yields its printable strings, not "".
    (tmp_path / "searchEngine.class").write_bytes(
        b"\xca\xfe\xba\xbe\x00\x00"
        + b"http://www.findsounds.com/ISAPI/search.dll?keywords="
        + b"\x00buildQuery"
    )
    ws = Workspace(roots=[WorkspaceRoot(label="unpacked", path=str(tmp_path))])
    src = reflexion._read_bundle_source(ws, "http://www.findsounds.com/ISAPI/search.dll?keywords=x")
    assert "CALL-SITE" in src and "searchEngine.class" in src
    assert "findsounds.com" in src  # the constant-pool string was extracted from the binary


def test_callsite_absent_for_a_genuinely_external_link(tmp_path) -> None:
    (tmp_path / "readme.txt").write_text("nothing about the endpoint here")
    ws = Workspace(roots=[WorkspaceRoot(label="unpacked", path=str(tmp_path))])
    assert reflexion._read_bundle_source(ws, "http://unreferenced.example/x") == ""


def test_eval_empty_when_no_contracts(tmp_path) -> None:
    ws = Workspace(roots=[WorkspaceRoot(label="unpacked", path=str(tmp_path))])
    assert reflexion.eval_recorded_contracts(_kb(), ws, Settings(), client=_FakeClient("x")) == []


# --- the escalate loop ----------------------------------------------------------------------------

_WRONG_REREAD = {
    "verdict": "wrong",
    "convergences": ["it proxies the URL"],
    "divergences": ["it also renders a UI panel — missed"],
    "absences": ["the nav buttons"],
    "escalate": "re-read",
    "reason": "missed the load-bearing UI",
}
_FIX = {**{k: "corrected " + k for k in reflexion._RECHAR_SCHEMA}}


def test_escalate_loops_wrong_then_corrects_to_sound() -> None:
    # grade(wrong,re-read) → recharacterise(fix) → grade(sound). Three calls, scripted in order.
    client = _SeqClient(_reply(**_WRONG_REREAD), _reply(**_FIX), _reply(**_SOUND))
    out = reflexion.escalate(
        {"url": "gettext.pl", "purpose": "proxy"}, "perl source", Settings(), client=client
    )
    assert out["history"] == ["wrong", "sound"]
    assert out["rounds"] == 1
    assert out["corrected"] is True
    assert out["grade"]["verdict"] == "sound"
    assert out["contract"]["purpose"] == "corrected purpose"  # the fix was merged in


def test_escalate_stops_at_max_rounds_and_bumps_to_human() -> None:
    # always wrong+re-read; calls interleave grade→rechar→grade… so the grade is always WRONG.
    client = _SeqClient(
        _reply(**_WRONG_REREAD),
        _reply(**_FIX),  # grade, rechar (round 1)
        _reply(**_WRONG_REREAD),
        _reply(**_FIX),  # grade, rechar (round 2)
        _reply(**_WRONG_REREAD),  # final grade (still wrong) — last reply repeats
    )
    out = reflexion.escalate({"url": "x.pl"}, "src", Settings(), client=client, max_rounds=2)
    assert out["rounds"] == 2  # hard stop
    assert out["grade"]["escalate"] == "needs-human"  # cheap options spent → conservator


def test_escalate_does_not_loop_on_terminal_escalation() -> None:
    # needs-runtime is terminal — no re-characterisation, one grade only.
    runtime = {**_WRONG_REREAD, "escalate": "needs-runtime"}
    client = _SeqClient(_reply(**runtime))
    out = reflexion.escalate({"url": "x.pl"}, "src", Settings(), client=client)
    assert out["rounds"] == 0
    assert out["corrected"] is False
    assert out["grade"]["escalate"] == "needs-runtime"


def test_escalate_cannot_reread_without_source() -> None:
    # wrong+re-read but no bundled source → the cheap path is exhausted immediately (no fix applied).
    client = _SeqClient(_reply(**_WRONG_REREAD))
    out = reflexion.escalate({"url": "http://external"}, "", Settings(), client=client)
    assert out["rounds"] == 0
    assert out["corrected"] is False


def test_eval_surfaces_a_correction_in_the_finding(tmp_path) -> None:
    (tmp_path / "gettext.pl").write_text("use LWP::Simple; # also prints a UI panel")
    ws = Workspace(roots=[WorkspaceRoot(label="unpacked", path=str(tmp_path))])
    kb = _kb(_contract_finding("gettext.pl", purpose="proxy", revival="reimplement"))
    client = _SeqClient(_reply(**_WRONG_REREAD), _reply(**_FIX), _reply(**_SOUND))
    out = reflexion.eval_recorded_contracts(kb, ws, Settings(), client=client)
    assert len(out) == 1
    d = out[0].detail
    assert d["verdict"] == "sound" and d["original_verdict"] == "wrong"
    assert d["corrected"] is True
    assert d["corrected_contract"]["purpose"] == "corrected purpose"


def test_grader_sees_only_the_contract_its_real_call_site_and_writes_the_verdict_last(
    tmp_path,
) -> None:
    # net-art regression: every page credits the artists' host in a comment, so a host-only
    # match handed the grader a page without the endpoint; the finding's bookkeeping (liveness,
    # origin class) was graded as claims; and a verdict-first shape had it judge before reconciling.
    (tmp_path / "index.html").write_text("<!-- designed for http://studio.example -->")
    nested = tmp_path / "site"
    nested.mkdir()
    (nested / "location.html").write_text('goodUrls[2] = "studio.example/lab/list.html";')
    ws = Workspace(roots=[WorkspaceRoot(label="unpacked", path=str(tmp_path))])
    captured: dict = {}

    class _Cap(_FakeClient):
        def _create(self, **kwargs):
            captured["prompt"] = kwargs["messages"][1]["content"]
            return super()._create(**kwargs)

    url = "http://studio.example/lab/list.html"
    kb = _kb(_contract_finding(url, purpose="sample URL fed to the parser", status="likely-dead"))
    reflexion.eval_recorded_contracts(kb, ws, Settings(), client=_Cap(_reply(**_SOUND)))
    prompt = captured["prompt"]
    assert "site/location.html" in prompt and "goodUrls" in prompt  # the member that holds it
    assert "sample URL fed to the parser" in prompt
    assert "likely-dead" not in prompt  # pipeline bookkeeping is not a claim to grade
    shape = prompt.rsplit("\n", 1)[-1]
    assert shape.index('"divergences"') < shape.index('"verdict"')  # reconcile first, then judge
