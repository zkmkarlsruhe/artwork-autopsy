"""The shared composition root: the use-LLM predicate + reasoner selection both entry points rely on."""

from autopsy.ai.pydanticai import StubReasoner
from autopsy.composition import compose_pipeline, reasoner_reason, wants_llm
from autopsy.config import get_settings


def _settings_with_key(key: str):
    s = get_settings()
    return s.model_copy(update={"llm": s.llm.model_copy(update={"api_key": key})})


def test_wants_llm_truth_table():
    assert wants_llm(_settings_with_key("sk-real")) is True
    assert wants_llm(_settings_with_key("")) is False
    assert wants_llm(_settings_with_key("sk-nokey")) is False
    # --no-llm forces it off even with a real key
    assert wants_llm(_settings_with_key("sk-real"), disabled=True) is False


def test_reasoner_reason_never_leaks_the_key():
    assert reasoner_reason(_settings_with_key("sk-real"), use_llm=True) == "api key present"
    assert reasoner_reason(_settings_with_key(""), use_llm=False) == "no api key"
    assert reasoner_reason(_settings_with_key("sk-nokey"), use_llm=False) == "key == sk-nokey"


def test_compose_pipeline_stub_when_no_llm():
    comp = compose_pipeline(_settings_with_key("sk-nokey"))
    assert comp.use_llm is False
    assert isinstance(comp.reasoner, StubReasoner)
    assert comp.deep_reader is not None
    assert comp.limits is not None
    assert callable(comp.dispatcher)
