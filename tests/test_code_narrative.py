"""The understand layer states what the work does from its code, with evidence class."""

from __future__ import annotations

from autopsy.ai.understand import _merge_with_template, template_understand_doc
from autopsy.domain.code_narrative import code_facts
from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer, SourceInfo, UnderstandDoc


def _f(kind: str, detail: dict, path: str = "/b/x") -> Finding:
    return Finding(
        kind=kind,
        layer=Layer.GUEST,
        summary="s",
        detail=detail,
        evidence="e",
        source_tool="t",
        confidence=Confidence.HIGH,
        target_path=path,
    )


def _kb() -> IntakeReport:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="a.zip"))
    kb.findings += [
        _f(
            "patch-structure",
            {
                "from": "show",
                "menus": [{"patcher": "/unit", "items": ["idle", "search", "aim", "act"]}],
                "parameters": [{"label": "speed (10)"}, {"label": "x"}, {"label": "(4000)"}],
                "tables": [{"name": "coll moves", "entries": ["nstore jump 1 5", "flags 1 0"]}],
            },
        ),
        _f("dependency", {"candidate_externals": ["tracker"]}),
        _f(
            "code-map",
            {"from": "tracker", "function_count": 3, "functions": ["main", "tracker_new", "Track"]},
        ),
    ]
    return kb


def test_facts_from_structure_and_code():
    facts = code_facts(_kb())
    assert (
        facts[0] == "[observed] A state menu in show /unit names 4 states: idle, search, aim, act."
    )
    assert "[observed] The artist labelled 1 adjustable parameters: speed (10)." in facts
    assert "[observed] Table `coll moves` holds 1 entries: jump." in facts
    assert (
        "[observed] Custom 68k code tracker: 3 function(s), named e.g. tracker_new, Track." in facts
    )


def test_facts_survive_an_llm_narration():
    kb = _kb()
    assert template_understand_doc(kb).how_it_behaves.startswith(
        "From the code:\n\n- [observed] A state menu"
    )
    llm = UnderstandDoc(
        job_id="j", identity="i", what_it_does="w", how_it_behaves="the model's words"
    )
    merged = _merge_with_template(llm, kb)
    assert merged.how_it_behaves.startswith("the model's words")
    assert "From the code:\n\n- [observed] A state menu" in merged.how_it_behaves
