"""``domain/network_profile.py`` — the autopsy→rvmc network-config.json (schema 1) builder.

All fixtures use synthetic ``*.invalid`` hosts; the profile is driven by the analyst's per-endpoint
transport verdict + the run-mode-derived default, never by a real artwork or a file extension."""

from __future__ import annotations

from autopsy.domain.model import Confidence, Finding, IntakeReport, Layer, SourceInfo
from autopsy.domain.network_profile import build_network_profile


def _kb() -> IntakeReport:
    return IntakeReport(job_id="j", source=SourceInfo(key="local", filename="work.zip"))


def _dead_link(url: str, **detail) -> Finding:
    return Finding(
        kind="dead-link",
        layer=Layer.NETWORK,
        summary=f"endpoint {url}",
        detail={"url": url, **detail},
        evidence="test",
        source_tool="test",
        confidence=Confidence.MEDIUM,
    )


def test_schema_and_keys_match_the_contract() -> None:
    """The shape MUST match the vmctl-core schema-1 contract exactly (a sibling repo mirrors it)."""
    prof = build_network_profile(_kb())
    assert prof["schema"] == 1
    assert set(prof) == {"schema", "transport", "wbc", "dns", "endpoints", "confidence"}
    assert set(prof["transport"]) == {
        "mode",
        "ports",
        "reconstruct_host_header",
        "reason",
        "evidence",
    }
    assert set(prof["wbc"]) == {
        "target_date",
        "target_date_source",
        "https",
        "follow_redirects",
        "clean_content",
        "live_fallback",
    }
    assert set(prof["dns"]) == {"wildcard", "seed_hosts"}
    assert prof["wbc"]["follow_redirects"] is True
    assert prof["wbc"]["live_fallback"] is False


def test_raw_socket_projector_yields_transparent_mode() -> None:
    kb = _kb()
    kb.findings.append(
        _dead_link(
            "http://art.example.invalid/feed",
            origin="artwork",
            transport="raw_socket",
            target_date="20010115",
            target_date_source="archive",
            clean_content=True,
            member="director:main.dir:120",
        )
    )
    prof = build_network_profile(kb)
    assert prof["transport"]["mode"] == "transparent"
    assert prof["transport"]["reconstruct_host_header"] is True
    assert prof["transport"]["ports"] == [80]
    assert prof["wbc"]["target_date"] == "20010115"
    assert prof["wbc"]["target_date_source"] == "archive"
    assert prof["wbc"]["clean_content"] is True
    assert "art.example.invalid" in prof["dns"]["seed_hosts"]
    assert prof["endpoints"][0]["transport"] == "raw_socket"


def test_proxy_aware_only_yields_wininet_proxy_mode() -> None:
    kb = _kb()
    # an ARTWORK (non-commodity) proxy_aware endpoint drives the verdict; a runtime-origin one would
    # be excluded (see test_runtime_helper_block_does_not_flip_artwork_verdict).
    kb.findings.append(
        _dead_link("http://update.invalid/x", origin="artwork", transport="proxy_aware")
    )
    prof = build_network_profile(kb)
    assert prof["transport"]["mode"] == "wininet_proxy"
    assert prof["transport"]["reconstruct_host_header"] is False


def test_mixed_transports_yield_mixed_mode() -> None:
    kb = _kb()
    kb.findings.append(_dead_link("http://a.invalid/", origin="artwork", transport="raw_socket"))
    kb.findings.append(_dead_link("http://b.invalid/", origin="artwork", transport="proxy_aware"))
    prof = build_network_profile(kb)
    assert prof["transport"]["mode"] == "mixed"
    assert prof["transport"]["reconstruct_host_header"] is True


def test_run_mode_default_when_analyst_left_transport_blank() -> None:
    """No per-endpoint transport → fall back to the RUN MODE (a projector detect finding) → transparent.
    Reuses runtime-dispatch/director_cast run-mode, not the extension."""
    kb = _kb()
    kb.findings.append(
        Finding(
            kind="runtime",
            layer=Layer.GUEST,
            summary="Director projector",
            detail={"kind": "projector"},
            evidence="director_cast",
            source_tool="director_cast",
            confidence=Confidence.HIGH,
        )
    )
    kb.findings.append(_dead_link("http://c.invalid/", origin="artwork"))  # transport unset
    prof = build_network_profile(kb)
    assert prof["transport"]["mode"] == "transparent"


def test_target_date_priority_archive_over_human_over_era() -> None:
    kb = _kb()
    kb.findings.append(
        _dead_link("http://a.invalid/", target_date="2003", target_date_source="authoring-era")
    )
    kb.findings.append(
        _dead_link("http://b.invalid/", target_date="2001", target_date_source="human")
    )
    kb.findings.append(
        _dead_link("http://c.invalid/", target_date="20010115", target_date_source="archive")
    )
    prof = build_network_profile(kb)
    assert prof["wbc"]["target_date"] == "20010115"
    assert prof["wbc"]["target_date_source"] == "archive"


def test_wildcard_dns_only_flagged_when_endpoint_marks_it() -> None:
    kb = _kb()
    kb.findings.append(_dead_link("http://d.invalid/", origin="artwork", transport="raw_socket"))
    assert build_network_profile(kb)["dns"]["wildcard"] is False
    kb.findings.append(_dead_link("http://user.invalid/", origin="artwork", wildcard_dns=True))
    assert build_network_profile(kb)["dns"]["wildcard"] is True


def _capability(transport: str) -> Finding:
    """A runtime/helper capability finding carrying a net-call block (commodity boilerplate)."""
    return Finding(
        kind="dependency",
        layer=Layer.NETWORK,
        summary="runtime updater helper",
        detail={
            "signal": "capability",
            "net_call_blocks": [
                {
                    "call": "URLDownloadToFile",
                    "block": "URLDownloadToFileW(0,u,p,0,0)",
                    "transport": transport,
                }
            ],
        },
        evidence="t",
        source_tool="t",
        confidence=Confidence.LOW,
    )


def test_runtime_helper_block_does_not_flip_artwork_verdict() -> None:
    """P1b doctrine: a proxy_aware RUNTIME helper block must NOT flip an otherwise raw_socket artwork
    to mixed. Deterministic block hints guide; the analyst-classified artwork endpoints decide."""
    kb = _kb()
    kb.findings.append(_dead_link("http://art.invalid/", origin="artwork", transport="raw_socket"))
    kb.findings.append(_capability("proxy_aware"))  # unrelated runtime updater block
    assert build_network_profile(kb)["transport"]["mode"] == "transparent"

    # and a proxy_aware endpoint the analyst tagged as RUNTIME origin is likewise excluded from the verdict
    kb.findings.append(
        _dead_link("http://update.invalid/", origin="runtime", transport="proxy_aware")
    )
    assert build_network_profile(kb)["transport"]["mode"] == "transparent"


def test_mixed_mode_ports_keep_80_even_with_an_https_endpoint() -> None:
    """P2: mixed mode ALWAYS keeps 80 (the raw/transparent side); 443 is added, never substituted."""
    kb = _kb()
    kb.findings.append(_dead_link("http://a.invalid/", origin="artwork", transport="raw_socket"))
    kb.findings.append(_dead_link("https://b.invalid/", origin="artwork", transport="proxy_aware"))
    prof = build_network_profile(kb)
    assert prof["transport"]["mode"] == "mixed"
    assert 80 in prof["transport"]["ports"]
    assert prof["transport"]["ports"] == [80, 443]


def test_empty_kb_still_emits_a_valid_profile() -> None:
    prof = build_network_profile(_kb())
    assert prof["schema"] == 1
    assert prof["endpoints"] == []
    assert prof["transport"]["mode"] in ("transparent", "wininet_proxy", "mixed")
