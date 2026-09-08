"""The workbench report card renders the NEW agentic-analyst structure (investigation section,
judged endpoint origin, revival runbook) — not just the old 3-layer view."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

_TPL = Path(__file__).resolve().parents[1] / "src" / "autopsy" / "web" / "templates"


def _render(**ctx) -> str:
    env = Environment(loader=FileSystemLoader(str(_TPL)), autoescape=select_autoescape())
    base = dict(
        status="done",
        behavior_diagram=None,
        run_diagram=None,
        job_id="j",
        runbook=None,
        suggestions=None,
    )
    base.update(ctx)
    return env.get_template("_report.html").render(**base)


def test_card_renders_investigation_components_and_endpoint_origin() -> None:
    manifest = {
        "verdict": "a net.art crawler",
        "investigation": {
            "what_it_is": "A Director movie that fetches images by user query.",
            "runtime": "Macromedia Director",
            "complete": True,
            "grounding": {"citations_valid": 5, "citations_hallucinated": []},
            "components": [
                {
                    "name": "browser.ls",
                    "role": "network client",
                    "summary": "builds the fetch URL",
                    "evidence": ["analysis:browser.ls:12"],
                }
            ],
            "unknowns": ["exact host list not recoverable"],
            "unexplored": ["the asset cast members"],
        },
        "layers": {
            "network": {
                "endpoints": [
                    {
                        "url": "http://images.google.com/images?q=",
                        "origin": "artwork",
                        "status": "likely-dead",
                        "handling": "proxy",
                    }
                ]
            }
        },
    }
    html = _render(manifest=manifest)
    assert "Investigation" in html
    assert "browser.ls" in html and "analysis:browser.ls:12" in html  # component + citation
    assert "Macromedia Director" in html  # runtime identification
    assert "exact host list not recoverable" in html  # unknowns
    assert "the asset cast members" in html  # deliberately-unexplored
    # the JUDGED endpoint origin (artwork vs runtime) is visible — the whole point of the mandate
    assert "artwork" in html and "images.google.com" in html


def test_card_without_investigation_still_renders() -> None:
    """A stub/no-LLM run (no investigation) must still render the layers, not error."""
    html = _render(manifest={"verdict": "x", "layers": {"host": {"base_os": "win-xp"}}})
    assert "Host / machine" in html and "win-xp" in html
    assert "Investigation" not in html  # absent when the analyst produced nothing
