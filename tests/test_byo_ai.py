"""Bring-your-own-AI: a per-job LiteLLM key (set by the dispatcher from the project's group) swaps
only the key for that run — base_url + tier aliases stay the server's; no key rides through unchanged."""

from __future__ import annotations

from autopsy.config import Settings
from autopsy.domain.model import Job, SourceInfo


def test_job_carries_optional_llm_api_key() -> None:
    job = Job(
        job_id="j1",
        source=SourceInfo(key="local", filename="a.zip"),
        workspace="/tmp/x",
        llm_api_key="sk-group-media-art",
    )
    back = Job.model_validate(job.model_dump(mode="json"))
    assert back.llm_api_key == "sk-group-media-art"
    # default: no override → server default
    plain = Job(job_id="j2", source=SourceInfo(key="local", filename="a.zip"), workspace="/tmp/y")
    assert plain.llm_api_key is None


def test_override_swaps_only_the_key_not_base_url_or_aliases() -> None:
    """The effective-settings swap execute_job applies: only api_key changes."""
    s = Settings()
    eff = s.model_copy(update={"llm": s.llm.model_copy(update={"api_key": "sk-user"})})
    assert eff.llm.api_key == "sk-user"
    assert eff.llm.base_url == s.llm.base_url  # gateway unchanged
    assert eff.llm.alias_agent == s.llm.alias_agent  # tier aliases unchanged
    assert s.llm.api_key != "sk-user"  # original settings not mutated
