"""Round 9 of the researcher report: no brief answer ends on an intro's dangling colon; the fact
table carries the src each frame declares, so a start answer can name a frameset's first pages.
Synthetic."""

from __future__ import annotations

import re

from autopsy.domain.model import KBBundle
from autopsy.domain.phases.synthesis import report_fact_table
from autopsy.domain.runtime_graph import EdgeRelation, GraphEdge
from autopsy.report.researcher import render_researcher_report_html
from tests.test_report_fetch_roles import _doc, _relay_kb


def test_no_brief_answer_ends_on_a_colon() -> None:
    intro = "To rebuild it you need the assets and the runtimes they depend on:"
    kb = _relay_kb()
    kb.synthesis = _doc(
        a0=f"{intro}\n\n- one Perl server\n- a browser with Flash",  # list follows: intro + items
        a1="The visitor opens index.html, which loads pick.html; it then lists:\n\n*Pages:* two.",
        a2=f"{intro}\n\n*Assets:* 3 html pages, 2 swf movies.\n\n*Runtimes:* Flash, Perl.",
        a3="**Network:**\n\n*Hosts:* none; it reads only its own files.",
    )
    page = render_researcher_report_html(KBBundle(manifest=kb), date="d")
    brief = page[page.index('<section class="brief">') : page.index("</section>")]
    leads = [re.sub(r"\s*<span.*", "", p) for p in re.findall(r"<p>(.*?)</p>", brief)]
    assert len(leads) == 4 and not [p for p in leads if p.rstrip().endswith(":")]
    assert "they depend on: one Perl server; a browser with Flash." in brief  # intro + items
    assert "<i>Assets:</i> 3 html pages" in brief  # the intro without its list is dropped


def test_the_fact_table_names_each_frames_initial_src() -> None:
    kb = _relay_kb()
    kb.run_graph.edges = [
        GraphEdge(
            src="site/index.html",
            dst=f"site/{d}",
            relation=EdgeRelation.INCLUDES,
            evidence=f"index.html frame src -> {d}",
        )
        for d in ("_blank0.html", "pick.html")
    ]
    line = "site/index.html declares its frames' initial src: site/_blank0.html, site/pick.html"
    assert line in report_fact_table(kb)


def test_unicode_hyphens_do_not_pass_the_label_guard_and_a_cut_list_keeps_its_items() -> None:
    """Regressions from one verify run: "classifies the work as mentions\u2011only" (a non-breaking
    hyphen) passed the ASCII guard; a list item whose first sentence named the analysis lost its
    marker, so "To reconstruct the artwork you need:" ended on its colon with no list after it."""
    from autopsy.domain.model import NetworkUse
    from autopsy.domain.phases.synthesis import answer_faults, internal_label

    for text in (
        "The network analysis classifies the work as mentions\u2011only.",
        "Its use is mentions\u2011only.",
        "The network\u00a0use is classified\u00a0as 'none'.",
    ):
        assert internal_label(text), text
    doc = _doc(a0="It draws.", a1="x", a2="y", a3="The work is mentions\u2011only.")
    assert any("mentions-only" in f for f in answer_faults(doc, _relay_kb(), NetworkUse()))

    kb = _relay_kb()
    kb.synthesis = _doc(
        a0="It draws.",
        a1="The visitor opens index.html.",
        a2="To reconstruct the artwork you need:\n"
        "- **Runtime**: A period browser, as the analyst's map notes. Any base system works.\n"
        "- **Files**: the pages and the movies.",
        a3="It fetches nothing.",
    )
    page = render_researcher_report_html(KBBundle(manifest=kb), date="d")
    words = page[page.index("In the analysis' words") :]
    words = words[: words.index("<h2>")]
    assert "<li><b>Runtime</b>: Any base system works.</li>" in words
    assert not re.search(r":(</b>|</i>)*</p>(?!<ul>)", words)
