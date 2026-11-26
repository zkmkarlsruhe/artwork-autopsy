"""Round 8 of the researcher report: the start answer leads with a start, never a paragraph that
only names sources or file roles; a list heading runs into its sub-list; "no additional external
services" is no denial of internet use. Synthetic."""

from __future__ import annotations

from autopsy.domain.model import KBBundle
from autopsy.domain.network_profile import network_answer_conflict
from autopsy.domain.phases.synthesis import answer_faults, states_start
from autopsy.report.researcher import _first_paragraph, render_researcher_report_html
from tests.test_report_fetch_roles import _doc, _relay_kb


def test_a_paragraph_naming_only_sources_and_roles_is_no_start() -> None:
    kb = _relay_kb()
    roles = (
        "These steps are documented by the file roles (index.html, pick.html, relay.pl) and the "
        "listed runtimes (Flash, Perl CGI)."
    )
    assert not states_start(roles, kb)
    assert states_start("index.html opens a menu; a click loads pick.html.", kb)
    assert not states_start("The work is a web piece built with Flash.", kb)  # no entry file
    assert not states_start("These steps are documented by the file roles (Start.exe).", kb)
    kb.entry_point = None  # no recorded entry: the action alone states the start
    assert states_start("Insert the CD and press Play.", kb)
    kb = _relay_kb()
    kb.synthesis = _doc(a1=f"1. **Launch** - index.html opens a menu.\n{roles}")
    faults = answer_faults(kb.synthesis, kb, kb.layers.network.network_use)
    assert any("must OPEN" in f for f in faults)
    # the brief takes the next paragraph that states the start, else the record's start sentence
    later = "The visitor opens index.html, which then loads pick.html."
    assert _first_paragraph(f"{roles}\n{later}", keep=lambda p: states_start(p, kb)) == later
    page = render_researcher_report_html(KBBundle(manifest=kb), date="d")
    brief = page[page.index("How it starts and runs") : page.index("What it needs to run")]
    assert "It starts from index.html" in brief and "documented by" not in brief


def test_a_list_heading_runs_into_its_sub_list() -> None:
    text = (
        "To rebuild it you need:\n- **Server**: one with Perl.\n- **Runtimes**:\n"
        "  * A 3D player plug-in.\n  * A period browser.\nThat is all."
    )
    lead = _first_paragraph(text)
    assert "Runtimes: A 3D player plug-in; A period browser." in lead and ":;" not in lead


def test_no_additional_services_is_no_denial_of_internet_use() -> None:
    use = _relay_kb().layers.network.network_use
    for extra in (
        "No additional external services (such as plug-in installers or CDN libraries) are "
        "required; the player and movies are bundled locally.",
        "No external installers or downloads are needed.",
    ):
        assert not network_answer_conflict(extra, use), extra
    for denial in (
        "The work needs no internet.",
        "It needs no external servers.",
        "No external services are contacted at runtime.",
    ):
        assert network_answer_conflict(denial, use), denial
