"""Deterministic recognition of COMMODITY infrastructure endpoints — universal runtime plumbing (OS/
runtime auto-update, PKI revocation, time-sync, XML/RDF namespace, telemetry) that a work touches
incidentally. DEMOTED (recorded + discounted from the scope gate), never deleted. Corpus-independent:
the same classification for every work, so not the forbidden per-artwork deny-list.
"""

from __future__ import annotations

import pytest

from autopsy.domain.commodity_endpoints import classify, is_commodity
from autopsy.domain.model import IntakeReport, NetworkEndpoint, SourceInfo
from autopsy.domain.pipeline import _commodity_endpoint_phase


@pytest.mark.parametrize(
    "url,category",
    [
        # OS / runtime auto-update (sub-domain match too).
        ("http://windowsupdate.microsoft.com/v9/", "os-update"),
        ("http://download.windowsupdate.com/msdownload/x.cab", "os-update"),
        ("https://javadl.oracle.com/webapps/download/AutoDL", "os-update"),
        ("http://fpdownload.macromedia.com/get/flashplayer/current", "os-update"),
        ("https://aus5.mozilla.org/update/3/x", "os-update"),
        ("http://www.macromedia.com/go/getflashplayer", "os-update"),  # mixed-use update path
        ("http://www.java.com/update/check", "os-update"),  # mixed-use update path
        # PKI revocation / policy — structural (subdomain / infix / path convention).
        ("http://ocsp.verisign.com/", "cert-revocation"),
        ("http://crl.microsoft.com/pki/crl/products/x.crl", "cert-revocation"),
        ("http://evsecure-ocsp.verisign.com/", "cert-revocation"),  # -ocsp. infix
        ("http://aia.entrust.net/root.cer", "cert-revocation"),  # AIA host + .cer path
        ("http://www.digicert.com/CPS", "cert-revocation"),
        ("http://pki.example.com/root.crt", "cert-revocation"),
        ("http://ctldl.windowsupdate.com/msdownload/x.cab", "os-update"),  # windowsupdate suffix
        # Time-sync.
        ("http://time.windows.com/", "time-sync"),
        ("ntp://pool.ntp.org", "time-sync"),
        ("http://europe.pool.ntp.org", "time-sync"),  # .pool.ntp.org suffix
        ("http://ntp1.example.org/", "time-sync"),  # numbered ntp host
        # XML/RDF namespace + spec identifiers.
        ("http://www.w3.org/1999/02/22-rdf-syntax-ns#", "namespace/spec"),
        ("http://www.w3.org/XML/1998/namespace", "namespace/spec"),  # reserved xml: namespace
        ("http://ns.adobe.com/xap/1.0/", "namespace/spec"),
        ("http://purl.org/dc/elements/1.1/", "namespace/spec"),
        ("http://schemas.openxmlformats.org/drawingml/2006/main", "namespace/spec"),
        ("http://java.sun.com/dtd/web-app_2_3.dtd", "namespace/spec"),  # mixed-use namespace path
        # Telemetry / crash.
        ("http://ssl.google-analytics.com/ga.js", "telemetry/crash"),
        ("https://watson.microsoft.com/report", "telemetry/crash"),
    ],
)
def test_universal_infra_is_classified(url: str, category: str) -> None:
    note = classify(url)
    assert note is not None, url
    assert note.startswith(category), note
    assert is_commodity(url)


@pytest.mark.parametrize(
    "url",
    [
        # Real artwork-candidate backends — must NOT be demoted.
        "http://art.example.jp/work/",
        "http://www.sounddogs.com/searchresults.asp",
        "http://images.google.com/images?q=x",  # a real fetch, not the update/telemetry host
        "http://4rl3.co/x",
        # A w3.org NON-namespace path (real docs/validator) is NOT a namespace identifier.
        "http://www.w3.org/WAI/",
        "http://validator.w3.org/check",
        # An arbitrary host that merely contains a keyword is not commodity.
        "http://update-my-art-piece.example/live",
        # Two-label guards: a bare vendor host that merely starts with time/crl must NOT match.
        "http://time.com/2001/cover",  # Time magazine, not a time server
        "http://crl.example",  # no second label → not a PKI responder pattern
        # java.sun.com NON-namespace path (a real doc/product page) is not demoted.
        "http://java.sun.com/products/javawebstart/",
    ],
)
def test_artwork_candidates_are_not_demoted(url: str) -> None:
    assert classify(url) is None, url
    assert not is_commodity(url)


def test_classify_is_total_on_garbage() -> None:
    for bad in ("", "   ", "not a url", "rbQHC://JsvQG", "%1", "http://"):
        assert classify(bad) is None


def test_phase_stamps_and_is_idempotent() -> None:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    kb.layers.network.endpoints = [
        NetworkEndpoint(url="http://windowsupdate.microsoft.com/v9/"),
        NetworkEndpoint(url="http://www.w3.org/1999/02/22-rdf-syntax-ns#"),
        NetworkEndpoint(url="http://art.example.jp/work/"),  # a real backend, untouched
    ]
    stamped = _commodity_endpoint_phase(kb)
    assert stamped == 2
    eps = kb.layers.network.endpoints
    assert eps[0].commodity.startswith("os-update")
    assert eps[1].commodity.startswith("namespace/spec")
    assert eps[2].commodity == ""  # the artwork backend is not demoted
    assert any("commodity-endpoints:" in t for t in kb.phase_trace)
    # Idempotent: a second pass stamps nothing new and doesn't clobber the artwork endpoint.
    assert _commodity_endpoint_phase(kb) == 0
    assert eps[2].commodity == ""


def test_phase_no_endpoints_is_a_noop() -> None:
    kb = IntakeReport(job_id="j", source=SourceInfo(key="local", filename="w.zip"))
    assert _commodity_endpoint_phase(kb) == 0
