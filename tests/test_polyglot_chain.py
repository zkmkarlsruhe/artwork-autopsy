"""The polyglot cross-format chain — encoded as a fixture + the behavior-map linker's TARGET.

The ``examples/breaking-news-mini`` fixture is a born-digital work whose behaviour is a chain that
crosses three languages (the shape of a real PHP+Flash news work):

    index.html  --POST-->  submit.php  --shell_exec-->  getnews.sh  --curl-->  news-source.example
    (front-end)            (handler)                    (fetcher)              (live endpoint)

We run the DETERMINISTIC pipeline (``StubReasoner`` — no LLM — plus the pure-python code-semantics
deep-reader, i.e. exactly what ``autopsy analyze --no-llm`` runs) over the fixture and inspect the
resulting :class:`~autopsy.domain.behavior_map.BehaviorMap`.

Two tiers of assertion:

* PASSING (true today) — each hop's raw material IS extracted: the front-end's POST to ``submit.php``,
  submit.php's ``shell_exec`` of a script, getnews.sh's ``curl`` to ``news-source.example``, and the
  three component nodes + the endpoint node. The material for the weld exists; it is just fragmented.

* TARGET (the weld — now built) — the map has a SINGLE
  CONNECTED directed path from the entry component THROUGH ``submit.php`` and ``getnews.sh`` to the
  ``news-source.example`` endpoint. Today the intermediate hops dead-end on ``state-store`` twins and
  the endpoint that names the host is mis-attributed to the entry, so no such path exists. When the
  connected path from the entry through the components to the endpoint (the linker's job).

See ``examples/breaking-news-mini/README.md`` for the intended flow.
"""

from __future__ import annotations

import zipfile
from collections import deque
from collections.abc import Iterable
from pathlib import Path

import pytest

from autopsy.ai.pydanticai import StubReasoner
from autopsy.composition import STATIC_ANALYSIS
from autopsy.domain.behavior_map import BehaviorMap, BehaviorNodeKind, BehaviorRelation
from autopsy.domain.model import IntakeReport, Job, JobContext, JobStatus, SourceInfo
from autopsy.domain.pipeline import run_pipeline
from autopsy.domain.runtime_graph import EdgeRelation
from autopsy.readers.ghidra import NullDeepReader
from autopsy.readers.routing import build_routing_deep_reader
from autopsy.readers.source_code import build_source_code_deep_reader
from autopsy.storage.local import LocalStorage

_FIXTURE = Path(__file__).resolve().parent.parent / "examples" / "breaking-news-mini"
#: The artwork members analyzed (README.md is human documentation, not part of the work).
_MEMBERS = ("index.html", "submit.php", "getnews.sh")


# ---------------------------------------------------------------------------
# Running the deterministic pipeline over the fixture
# ---------------------------------------------------------------------------


def _stage(storage: LocalStorage, job_id: str) -> Job:
    """Stage the fixture members into a zip in the job workspace, as the CLI does for an upload."""
    ws = Path(storage.workspace_path(job_id))
    bundle = ws / "breaking-news-mini.zip"
    with zipfile.ZipFile(bundle, "w") as zf:
        for name in _MEMBERS:
            zf.writestr(name, (_FIXTURE / name).read_bytes())
    return Job(
        job_id=job_id,
        source=SourceInfo(key="local", filename="breaking-news-mini.zip"),
        workspace=str(ws),
        status=JobStatus.QUEUED,
        context=JobContext(),
    )


@pytest.fixture
async def kb(tmp_path: Path) -> IntakeReport:
    """The accumulated KB from a deterministic (no-LLM) run over the polyglot fixture.

    Wires the pure-python code-semantics deep-reader (``server_script``) so the PHP/bash hops fire
    their ``exec-sink`` / ``fetch-mechanism`` findings — exactly the router ``autopsy analyze``
    builds, minus the side-car-backed binary readers this fixture never needs.
    """
    storage = LocalStorage(root=str(tmp_path / "state"))
    job = _stage(storage, "job-polyglot")
    deep_reader = build_routing_deep_reader(
        NullDeepReader(), subreaders={"server_script": build_source_code_deep_reader()}
    )
    return await run_pipeline(
        job,
        reasoner=StubReasoner(),
        storage=storage,
        deep_reader=deep_reader,
        analysis=STATIC_ANALYSIS,
    )


# ---------------------------------------------------------------------------
# Small helpers — finding lookups + directed-path connectivity over the map
# ---------------------------------------------------------------------------


def _findings(kb: IntakeReport, kind: str) -> list:
    return [f for f in kb.findings if f.kind == kind]


def _base(path: str | None) -> str:
    return Path(path).name if path else ""


def _component_id(kb: IntakeReport, basename: str) -> str:
    """The behavior-map file-role id for a member, resolving through the entry-point path.

    File-role identity is unified onto ``file:<member>`` (kind is a promotable attribute, not part of
    the id — see domain.behavior._file_id): the entry maps to ``file:<entry.path>``, every other member
    to ``file:<member>``. The fixture is flat so the member id is just the basename, but resolve rather
    than hard-code so the test stays honest about the id scheme the linker must target.
    """
    ep = kb.entry_point
    if ep is not None and _base(ep.path) == basename:
        return f"file:{ep.path}"
    return f"file:{basename}"


def _reachable(bmap: BehaviorMap, src: str, dst: str) -> bool:
    """Is there a directed path ``src -> … -> dst`` over the behavior-map edges?"""
    if src == dst:
        return True
    adj: dict[str, list[str]] = {}
    for e in bmap.edges:
        adj.setdefault(e.src, []).append(e.dst)
    seen: set[str] = {src}
    queue: deque[str] = deque([src])
    while queue:
        node = queue.popleft()
        for nxt in adj.get(node, ()):
            if nxt == dst:
                return True
            if nxt not in seen:
                seen.add(nxt)
                queue.append(nxt)
    return False


def _news_endpoints(bmap: BehaviorMap) -> list[str]:
    """Every endpoint node id that names the news-source host."""
    return [n.id for n in bmap.endpoints() if "news-source.example" in n.id]


def _reaches_any(bmap: BehaviorMap, src: str, dsts: Iterable[str]) -> bool:
    return any(_reachable(bmap, src, d) for d in dsts)


# ---------------------------------------------------------------------------
# PASSING — the raw material of every hop is individually extracted (true today)
# ---------------------------------------------------------------------------


def test_frontend_hop_posts_to_submit_php(kb: IntakeReport) -> None:
    """Hop 1 — the front-end HTML/JS is seen to POST to ``submit.php``."""
    # web_behavior lifts the fetch call site: a network-call behavior naming the submit.php target.
    net = [
        f
        for f in _findings(kb, "behavior")
        if f.detail.get("behavior_kind") == "network-call"
        and str(f.detail.get("url", "")).endswith("submit.php")
    ]
    assert net, "web_behavior should record the front-end's fetch() to submit.php"

    bmap = kb.behavior_map
    front = bmap.get(_component_id(kb, "index.html"))
    assert front is not None and front.kind is BehaviorNodeKind.COMPONENT
    # the network-call is also lifted to its own behavior node hanging off the front-end member.
    assert any(n.id.startswith("behavior:network-call:") for n in bmap.nodes)
    # the front-end -> submit.php reference exists at the structural (run-graph) layer.
    assert any(
        _base(e.src) == "index.html"
        and _base(e.dst) == "submit.php"
        and e.relation in (EdgeRelation.SUBMITS, EdgeRelation.READS)
        for e in kb.run_graph.edges
    )


def test_exec_hop_submit_php_shells_out_to_a_script(kb: IntakeReport) -> None:
    """Hop 2 — submit.php is seen to ``shell_exec`` an external script."""
    execs = [f for f in _findings(kb, "exec-sink") if _base(f.target_path) == "submit.php"]
    assert execs, "code-semantics should record submit.php's shell_exec sink"
    assert any(str(f.detail.get("sink", "")).lower() == "shell_exec" for f in execs)

    bmap = kb.behavior_map
    assert bmap.get(_component_id(kb, "submit.php")) is not None
    # the exec is lifted to a behavior:exec node that names submit.php.
    assert any(n.id.startswith("behavior:exec:") and "submit.php" in n.id for n in bmap.nodes), [
        n.id for n in bmap.nodes if n.id.startswith("behavior:exec:")
    ]
    # the handler -> script reference exists structurally (deep_text file-reference fold).
    assert any(
        _base(e.src) == "submit.php" and _base(e.dst) == "getnews.sh" for e in kb.run_graph.edges
    )


def test_network_hop_getnews_curls_the_news_host(kb: IntakeReport) -> None:
    """Hop 3 — getnews.sh is seen to curl ``news-source.example``."""
    fetches = [
        f for f in _findings(kb, "fetch-mechanism") if f.detail.get("host") == "news-source.example"
    ]
    assert fetches, "code-semantics should record getnews.sh's curl to news-source.example"

    bmap = kb.behavior_map
    assert bmap.get(_component_id(kb, "getnews.sh")) is not None
    # news-source.example surfaces as an endpoint the understand doc + rvmc can target.
    assert _news_endpoints(bmap), [n.id for n in bmap.endpoints()]
    # and the fetcher is already wired to a news-source endpoint (this leg is welded today).
    getnews = _component_id(kb, "getnews.sh")
    assert any(
        e.src == getnews
        and e.relation is BehaviorRelation.TALKS_TO
        and "news-source.example" in e.dst
        for e in bmap.edges
    )


def test_all_four_map_nodes_exist_and_are_welded(kb: IntakeReport) -> None:
    """The raw material is all there: three component nodes + the news-source endpoint — yet the
    entry cannot reach the endpoint THROUGH the chain (that is the weld the linker owes)."""
    bmap = kb.behavior_map
    for basename in _MEMBERS:
        assert bmap.get(_component_id(kb, basename)) is not None, basename
    assert _news_endpoints(bmap)
    # After the behavior-linker runs, the fragments are welded: the entry reaches submit.php.
    entry = _component_id(kb, "index.html")
    submit = _component_id(kb, "submit.php")
    assert _reachable(bmap, entry, submit), "front -> submit.php should be welded by the linker"


# ---------------------------------------------------------------------------
# TARGET — the weld, now produced by the behavior-map linker (domain/behavior_linker.py).
# ---------------------------------------------------------------------------


def test_weld_front_invokes_submit_php(kb: IntakeReport) -> None:
    """The linker welds the front-end's ``fetch("submit.php")`` into an edge onto the submit.php
    COMPONENT (today it lands only as a bare 'submit.php' url string / a state-store twin)."""
    bmap = kb.behavior_map
    front = _component_id(kb, "index.html")
    submit = _component_id(kb, "submit.php")
    assert any(e.src == front and e.dst == submit for e in bmap.edges)


def test_weld_submit_php_invokes_getnews(kb: IntakeReport) -> None:
    """The linker resolves submit.php's ``shell_exec(./getnews.sh)`` into a component->component
    INVOKES edge (today the exec behavior hangs off the entry root and names the script only as an
    ``argv_script`` detail string; the component link points at a state-store twin)."""
    bmap = kb.behavior_map
    submit = _component_id(kb, "submit.php")
    getnews = _component_id(kb, "getnews.sh")
    assert any(
        e.src == submit and e.dst == getnews and e.relation is BehaviorRelation.INVOKES
        for e in bmap.edges
    )


def test_weld_connected_path_entry_to_news_endpoint(kb: IntakeReport) -> None:
    """The weld proof: a single directed path from the entry component, THROUGH submit.php and
    getnews.sh, to a news-source endpoint.

    The check composes the three legs so the path must traverse the intermediate component nodes —
    a naive entry->endpoint reachability would spuriously pass on today's mis-attributed
    ``entry --talks-to--> endpoint:news-source.example`` root-link.
    """
    bmap = kb.behavior_map
    entry = _component_id(kb, "index.html")
    submit = _component_id(kb, "submit.php")
    getnews = _component_id(kb, "getnews.sh")
    news = _news_endpoints(bmap)
    assert news, "no news-source endpoint node in the map"
    assert _reachable(bmap, entry, submit), "front -> submit.php not connected"
    assert _reachable(bmap, submit, getnews), "submit.php -> getnews.sh not connected"
    assert _reaches_any(bmap, getnews, news), "getnews.sh -> news-source endpoint not connected"
