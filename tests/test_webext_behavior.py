"""Fixture-based test for the pure-Python ``webext_behavior`` static tool (no browser needed).

A synthetic AdNauseam-class WebExtension manifest exercises the four identity-defining behaviours
(net-reach / dom-injection / background / net-intercept) + a minimal legacy ``install.rdf``. Real-work
validation on the blind-24 corpus (AdNauseam et al., on the box) is still pending.
"""

from __future__ import annotations

import json
from pathlib import Path

from autopsy.domain.model import IntakeReport, Layer
from autopsy.static.registry import REGISTRY
from autopsy.static.tools.webext_behavior import webext_behavior

# A realistic AdNauseam-class WebExtension manifest.
_MANIFEST = {
    "manifest_version": 3,
    "name": "Ad Jammer",
    "version": "1.2.0",
    "host_permissions": ["*://*/*", "https://ads.tracker.net/*"],
    "content_scripts": [
        {"matches": ["*://*/*"], "js": ["inject.js"], "run_at": "document_start"},
    ],
    "background": {"service_worker": "background.js"},
    "permissions": ["webRequest", "webRequestBlocking", "tabs", "storage"],
}


def _kinds(findings: list) -> set[str]:
    return {f.detail.get("behavior_kind") for f in findings if f.kind == "behavior"}


def test_self_registered_phase1() -> None:
    import autopsy.static.tools  # noqa: F401

    assert "webext_behavior" in {spec.name for spec in REGISTRY.all()}
    assert 1 in REGISTRY.get("webext_behavior").phases


def test_webextension_behaviours(empty_kb: IntakeReport, tmp_path: Path) -> None:
    f = tmp_path / "manifest.json"
    f.write_text(json.dumps(_MANIFEST), "utf-8")
    findings = webext_behavior(str(f), empty_kb)
    kinds = _kinds(findings)

    # The four identity-defining behaviours.
    assert {"net-reach", "dom-injection", "background", "net-intercept"} <= kinds

    # net-reach names ALL sites and the concrete host is promoted to a fetch-mechanism endpoint.
    net = next(f for f in findings if f.detail.get("behavior_kind") == "net-reach")
    assert net.detail["scope"] == "all-sites"
    assert "ads.tracker.net" in net.detail["hosts"]
    fetch = [f for f in findings if f.kind == "fetch-mechanism"]
    assert any(f.detail["host"] == "ads.tracker.net" for f in fetch)
    assert all(f.layer is Layer.NETWORK for f in fetch)

    # dom-injection carries the injected script in detail['ref'] (the linker weld target).
    inj = next(f for f in findings if f.detail.get("behavior_kind") == "dom-injection")
    assert inj.detail["ref"] == "inject.js"

    # background points at the service worker.
    bg = next(f for f in findings if f.detail.get("behavior_kind") == "background")
    assert bg.detail["ref"] == "background.js"

    # net-intercept flags the blocking webRequest APIs (AdNauseam-class); tabs/storage are capabilities.
    icept = next(f for f in findings if f.detail.get("behavior_kind") == "net-intercept")
    assert "webRequestBlocking" in icept.detail["apis"]
    assert (
        "tabs"
        in next(f for f in findings if f.detail.get("behavior_kind") == "capability").detail[
            "permissions"
        ]
    )


def test_install_rdf_legacy_overlay(empty_kb: IntakeReport, tmp_path: Path) -> None:
    rdf = (
        '<?xml version="1.0"?>'
        '<RDF xmlns="http://www.w3.org/1999/02/22-rdf-syntax-ns#" '
        'xmlns:em="http://www.mozilla.org/2004/em-rdf#">'
        '<Description about="urn:mozilla:install-manifest">'
        "<em:id>jammer@example.net</em:id>"
        "<em:name>Legacy Jammer</em:name>"
        "<em:targetApplication><Description>"
        "<em:id>{ec8030f7-c20a-464f-9b0e-13a3a9e97384}</em:id>"
        "<em:minVersion>3.0</em:minVersion><em:maxVersion>28.*</em:maxVersion>"
        "</Description></em:targetApplication>"
        "</Description></RDF>"
    )
    f = tmp_path / "install.rdf"
    f.write_text(rdf, "utf-8")
    findings = webext_behavior(str(f), empty_kb)

    legacy = next(f for f in findings if f.detail.get("behavior_kind") == "legacy-overlay")
    assert legacy.detail["min_version"] == "3.0"
    assert legacy.detail["max_version"] == "28.*"
    assert legacy.detail["target_app"] == "{ec8030f7-c20a-464f-9b0e-13a3a9e97384}"
    assert "Legacy Jammer" in legacy.summary


def test_does_not_fire_on_plain_json(empty_kb: IntakeReport, tmp_path: Path) -> None:
    """A non-manifest .json (a config/data file) must yield nothing — the guard's whole point."""
    f = tmp_path / "config.json"
    f.write_text(json.dumps({"volume": 11, "theme": "dark", "servers": ["a", "b"]}), "utf-8")
    assert webext_behavior(str(f), empty_kb) == []

    # A non-object JSON and malformed JSON are also silent (parse-never-crash).
    (tmp_path / "list.json").write_text("[1, 2, 3]", "utf-8")
    assert webext_behavior(str(tmp_path / "list.json"), empty_kb) == []
    (tmp_path / "bad.json").write_text("{not json", "utf-8")
    assert webext_behavior(str(tmp_path / "bad.json"), empty_kb) == []


def test_does_not_fire_on_plain_rdf(empty_kb: IntakeReport, tmp_path: Path) -> None:
    """An unrelated .rdf (no em-rdf namespace) is not an install manifest — yield nothing."""
    f = tmp_path / "feed.rdf"
    f.write_text(
        '<?xml version="1.0"?><rdf:RDF '
        'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        "<channel><title>a feed</title></channel></rdf:RDF>",
        "utf-8",
    )
    assert webext_behavior(str(f), empty_kb) == []
