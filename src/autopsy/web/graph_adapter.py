"""KB -> viewer-JSON adapter + a synthetic sample generator for the interactive graph viewer.

The interactive viewer (``/ui/jobs/{id}/graph``) eats ONE flat JSON shape, independent of which of
the three understand-layer graphs a node/edge came from::

    {
      "nodes": [{"id","label","kind","source_kind", ...}],
      "edges": [{"src","dst","label","mechanism","trigger","kind"}],
      "meta":  {"job_id","source","counts":{...}}
    }

Two producers live here:

  * :func:`graph_json_from_report` — the REAL adapter. It reads a persisted ``IntakeReport``
    manifest and merges its three graphs (run-graph, behavior-map, invocation-causality) into the
    flat shape. This is the integration seam: see the ``# KB SEAM`` comments for exactly which KB
    field becomes which node/edge attribute.
  * :func:`sample_graph` — a deterministic synthetic generator (a few hundred-to-thousand nodes shaped
    like a big folder-clustered PHP work with 1000+ causal edges) so the viewer is demoable
    standalone, before the pipeline is wired.

The module is framework-free apart from the pydantic models it validates against, and is runnable as
a CLI to dump a standalone sample dataset::

    python -m autopsy.web.graph_adapter --nodes 1200 --seed 7 > sample-graph.json
"""

from __future__ import annotations

import random
from typing import Any

# ---------------------------------------------------------------------------
# Node/edge "kind" vocabularies the viewer's filter chips key off. Kept as a
# flat set of strings (not the pydantic StrEnums) so the JSON is self-describing
# and the viewer needs no server round-trip to know the legend.
# ---------------------------------------------------------------------------

#: source_kind — where the node's evidence CAME FROM (a viewer filter, charter distinction between
#: the artist's original tree and decompiler output). Anything we cannot attribute is "original".
SOURCE_ORIGINAL = "original"
SOURCE_DECOMPILED = "decompiled"


# ===========================================================================
# REAL adapter — IntakeReport manifest -> flat viewer JSON
# ===========================================================================
#
# The node/edge merge itself now lives in the DOMAIN (autopsy.domain.unified_graph),
# so the static report SVG and this interactive viewer share ONE canonical node
# identity (file:{MemberId}) and can't drift into disconnected islands. This
# adapter is a thin manifest->JSON shell around it.


def graph_json_from_report(manifest: dict[str, Any], *, job_id: str = "") -> dict[str, Any]:
    """Validate a persisted ``IntakeReport`` manifest and project its three graphs into the flat viewer
    shape via the shared :func:`autopsy.domain.unified_graph.unified_graph`. Degrades gracefully: a
    malformed / empty manifest yields an empty graph (the route then falls back to the sample), never a
    500."""
    from autopsy.domain.model import IntakeReport
    from autopsy.domain.unified_graph import unified_graph

    try:
        report = IntakeReport.model_validate(manifest)
    except Exception:
        return {
            "nodes": [],
            "edges": [],
            "meta": {"job_id": job_id, "source": "empty", "counts": {}},
        }

    g = unified_graph(report)
    return {
        "nodes": g["nodes"],
        "edges": g["edges"],
        "meta": {
            "job_id": job_id,
            "source": "report",
            "counts": {"nodes": len(g["nodes"]), "edges": len(g["edges"])},
        },
    }


# ===========================================================================
# Synthetic sample generator (standalone demo / scale test)
# ===========================================================================

_FOLDERS = [
    "admin",
    "newsfeeds",
    "auth",
    "gallery",
    "lib",
    "includes",
    "templates",
    "uploads",
    "cron",
    "api",
    "shop",
    "forum",
    "user",
    "media",
    "config",
]
_MECHANISMS = ["require", "include", "http-get", "http-post", "fopen", "system", "eval", "redirect"]
_TRIGGERS = ["load", "click", "submit", "cron", "on-error", "boot", "timer"]
_ROLES = ["entry", "config", "data", "asset", "page", "binary", "dll", "network"]
_EXTERNAL_HOSTS = [
    "art-backend.example.jp",
    "192.168.122.1",
    "counter.example.net",
    "ads.geocities.com",
    "cgi.dead-host.org",
    "api.stripe-legacy.com",
]


def sample_graph(n_nodes: int = 900, *, seed: int = 42) -> dict[str, Any]:
    """A deterministic, folder-clustered synthetic graph shaped like a big PHP work.

    ~``n_nodes`` file nodes across ~15 folders + a handful of dead external endpoints, wired with
    hub-heavy invocation-causality edges (a shared ``config.php``/``db.php`` every file requires,
    plus scattered http/system seams). Edge count runs well past node count (the 1700+-edge PHP
    case). Mixes ``source_kind`` so the original|decompiled filter has something to bite on."""
    rng = random.Random(seed)
    nodes: list[dict] = []
    edges: list[dict] = []

    # Per-folder hubs everything requires (creates the high-degree structure that stresses layout).
    hubs = [f"file:{fld}/config.php" for fld in ("config", "lib", "includes")]
    for hid in hubs:
        nodes.append(
            {
                "id": hid,
                "label": hid.split(":", 1)[1],
                "kind": "config",
                "source_kind": SOURCE_ORIGINAL,
                "graph": "causal",
                "weight": 1.0,
                "important": True,
                "detail": {"note": "shared hub"},
            }
        )

    files: list[str] = []
    for i in range(n_nodes):
        fld = _FOLDERS[i % len(_FOLDERS)]
        name = (
            f"{fld}/{rng.choice(['page', 'view', 'ctrl', 'model', 'util', 'feed', 'hook'])}{i}.php"
        )
        nid = f"file:{name}"
        files.append(nid)
        decompiled = rng.random() < 0.18  # ~a fifth came from a decompiler
        nodes.append(
            {
                "id": nid,
                "label": name,
                "kind": rng.choice(_ROLES),
                "source_kind": SOURCE_DECOMPILED if decompiled else SOURCE_ORIGINAL,
                "graph": "causal",
                "weight": rng.random(),
                "important": rng.random() < 0.05,
                "folder": fld,
                "detail": {},
            }
        )

    for host in _EXTERNAL_HOSTS:
        nid = f"endpoint:{host}"
        nodes.append(
            {
                "id": nid,
                "label": host,
                "kind": "network",
                "source_kind": SOURCE_ORIGINAL,
                "graph": "causal",
                "weight": 0.0,
                "important": False,
                "detail": {"likely": "dead"},
            }
        )

    endpoints = [f"endpoint:{h}" for h in _EXTERNAL_HOSTS]

    def add_edge(src: str, dst: str, kind: str = "causal") -> None:
        edges.append(
            {
                "src": src,
                "dst": dst,
                "label": f"{rng.choice(_TRIGGERS)} · {rng.choice(_MECHANISMS)}",
                "mechanism": rng.choice(_MECHANISMS),
                "trigger": rng.choice(_TRIGGERS),
                "kind": kind,
                "tier": rng.choice([1, 2, 3]),
                "detail": {},
            }
        )

    # Every file requires 1-3 hubs (the connectivity backbone) + a couple of intra-folder calls +
    # a small fraction reach an external endpoint. This yields ~2-4x edges:nodes.
    for f in files:
        for hub in rng.sample(hubs, k=rng.randint(1, 3)):
            add_edge(f, hub, "structural")
        for _ in range(rng.randint(0, 3)):
            add_edge(f, rng.choice(files))
        if rng.random() < 0.12:
            add_edge(f, rng.choice(endpoints))

    return {
        "nodes": nodes,
        "edges": edges,
        "meta": {
            "job_id": "sample",
            "source": "sample",
            "counts": {"nodes": len(nodes), "edges": len(edges)},
        },
    }


def _main() -> None:
    import argparse
    import json
    import sys

    ap = argparse.ArgumentParser(description="Dump a synthetic viewer graph JSON to stdout.")
    ap.add_argument("--nodes", type=int, default=900)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()
    json.dump(sample_graph(args.nodes, seed=args.seed), sys.stdout)
    sys.stdout.write("\n")


if __name__ == "__main__":  # python -m autopsy.web.graph_adapter --nodes 1200 > sample-graph.json
    _main()
