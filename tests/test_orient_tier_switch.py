"""Tests for the orient retry loop's tier-switch trigger (permanent-400 fail-fast).

The nondeterministic provider parse-400 (`<|constrain|>commentary`) justified blind retries;
a VERBATIM repeat of a permanent client error does not — that is the alias rejecting the
request shape, and the remaining attempts switch to the think tier."""

from __future__ import annotations

from autopsy.ai.pydanticai import _same_permanent_error


class _Err(Exception):
    def __init__(self, msg: str, status: int | None):
        super().__init__(msg)
        self.status_code = status


def test_identical_permanent_error_triggers_switch():
    a = _Err("BadRequest: unexpected tokens", 400)
    b = _Err("BadRequest: unexpected tokens", 400)
    assert _same_permanent_error(a, b) is True


def test_first_failure_never_switches():
    assert _same_permanent_error(None, _Err("BadRequest", 400)) is False


def test_differing_text_is_a_fresh_draw():
    a = _Err("unexpected tokens remaining: Some(A)", 400)
    b = _Err("unexpected tokens remaining: Some(B)", 400)
    assert _same_permanent_error(a, b) is False


def test_transient_error_keeps_retrying_same_alias():
    a = _Err("Internal server error", 500)
    b = _Err("Internal server error", 500)
    assert _same_permanent_error(a, b) is False
