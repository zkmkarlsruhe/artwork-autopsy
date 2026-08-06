/*
 * artwork-autopsy — flow viewer for researchers (art historians, not RE/coders).
 *
 * A node-editor view in the n8n / Node-RED idiom: titled boxes, wires, drill
 * open/close — NOT a force cloud and NOT a dot matrix. Reads as "the work starts
 * HERE, and on THIS event it does THAT".
 *
 * Layout  : ELK (elkjs, vendored) — layered left-to-right. We do NOT hand-roll
 *           graph layout; ELK is the solved tool.
 * Render  : Drawflow (vendored) — the node boxes + bezier wires + pan/zoom.
 * Glue    : edge-label overlay (Drawflow has no native edge labels) + the
 *           default-to-entry drill (show the start + its first hop, expand on
 *           click), which is all this file really owns.
 *
 * No build step: ELK and Drawflow are UMD globals loaded via <script>, this is a
 * plain IIFE — matching how the repo vendors mermaid/htmx.
 */
(function () {
  "use strict";

  // kind -> {word (historian-facing), icon, colour}. Unknown kinds fall back.
  var KIND = {
    entry:                { word: "Start",    icon: "▶", color: "#2563eb" },
    archive:              { word: "Package",  icon: "▦", color: "#78716c" },
    component:            { word: "File",      icon: "▤", color: "#0ea5e9" },
    "invoker-file":       { word: "File",      icon: "▤", color: "#0ea5e9" },
    "seam-file":          { word: "Opens",     icon: "⤷", color: "#14b8a6" },
    asset:                { word: "Asset",     icon: "◈", color: "#16a34a" },
    "media-asset":        { word: "Media",     icon: "♪", color: "#16a34a" },
    data:                 { word: "Data",      icon: "▧", color: "#65a30d" },
    "state-store":        { word: "Data store",icon: "▧", color: "#65a30d" },
    config:               { word: "Config",    icon: "⚙", color: "#ca8a04" },
    behavior:             { word: "Behaviour", icon: "✷", color: "#a855f7" },
    "runtime-dependency": { word: "Needs",     icon: "▣", color: "#0891b2" },
    network:              { word: "Network",   icon: "🌐", color: "#dc2626" },
    "network-endpoint":   { word: "Server",    icon: "🌐", color: "#dc2626" },
    output:               { word: "Shows",     icon: "▶", color: "#0d9488" },
  };
  function kindOf(n) { return KIND[n.kind] || { word: n.kind || "?", icon: "•", color: "#64748b" }; }

  // relationship -> plain-language verb for the wire label.
  var VERB = {
    contains: "contains", bundles: "bundles in", includes: "includes",
    invokes: "runs", "depends-on": "needs", "talks-to": "connects to",
    connects: "connects to", reads: "reads", renders: "draws", frame: "frame",
    "script-load": "loads script", "url =": "sets URL", put: "writes",
  };
  function edgeText(e) {
    var mech = e.mechanism || "";
    var verb = VERB[mech] || mech || "→";
    if (e.trigger) return "on " + e.trigger + " · " + verb;      // the causal "because"
    return verb;
  }
  function niceLabel(n) {
    var l = String(n.label || n.id || "");
    if (l.indexOf("/") >= 0) l = l.slice(l.lastIndexOf("/") + 1);
    if (l.indexOf(":") >= 0 && l.length > 40) l = l.slice(l.lastIndexOf(":") + 1);
    return l.length > 42 ? l.slice(0, 40) + "…" : l;
  }

  var NODE_W = 210, NODE_H = 60;
  var TARGET_VISIBLE = 48;   // opening view aims for ~this many boxes (historian-legible)
  var CHILD_CAP = 40;        // one expand reveals at most this many children (rest stay +N)
  var HARD_MAX = 240;        // absolute ceiling so ELK never chokes

  function GraphViewer(rootEl) {
    this.root = rootEl;
    this.nodesById = new Map();
    this.out = new Map();          // id -> [{to, edge}]
    this.expanded = new Set();
    this.roots = [];
    this.dfId = new Map();         // graph id -> drawflow node id
    this._build();
  }

  GraphViewer.prototype._build = function () {
    var host = this.root.querySelector("#fg-host");
    host.innerHTML = "";
    var df = document.createElement("div");
    df.id = "drawflow"; df.className = "flow-canvas";
    host.appendChild(df);

    var editor = new Drawflow(df);
    editor.reroute = true;
    editor.editor_mode = "edit";   // n8n-style: drag nodes to reposition, drag bg to pan
    editor.zoom_min = 0.05; editor.zoom_max = 3; editor.zoom_value = 0.12;
    editor.start();
    this.editor = editor;

    var self = this;
    editor.on("nodeSelected", function (id) { self._onSelect(id); });
    editor.on("nodeMoved", function () { self._reposLabels(); });   // labels follow drags

    // plain mouse-wheel = zoom, anchored under the cursor. We do NOT use Drawflow's
    // zoom_in/out — those rescale canvas_x about the flow origin, which flings the
    // graph offscreen after a manual Fit. Our _zoomBy keeps the anchor fixed and
    // keeps Drawflow's state (zoom / zoom_last_value / canvas_x) consistent.
    df.addEventListener("wheel", function (ev) {
      ev.preventDefault();
      ev.stopImmediatePropagation();          // own it fully (block Drawflow's Ctrl-zoom desync)
      var r = df.getBoundingClientRect();
      self._zoomBy(ev.deltaY > 0 ? 0.88 : 1.14, ev.clientX - r.left, ev.clientY - r.top);
    }, { passive: false, capture: true });
  };

  // ---- data load ----------------------------------------------------------
  GraphViewer.prototype.load = function (data) {
    var self = this;
    var links = data.links || data.edges || [];
    this.nodesById = new Map();
    (data.nodes || []).forEach(function (n) { self.nodesById.set(n.id, n); self.out.set(n.id, []); });
    var indeg = new Map();
    this.nodesById.forEach(function (_, id) { indeg.set(id, 0); });
    this.edges = links.map(function (e) {
      var s = e.src != null ? e.src : e.source, t = e.dst != null ? e.dst : e.target;
      return { src: s, dst: t, mechanism: e.mechanism, trigger: e.trigger, label: e.label, detail: e.detail };
    }).filter(function (e) { return self.nodesById.has(e.src) && self.nodesById.has(e.dst); });
    this.edges.forEach(function (e) {
      self.out.get(e.src).push({ to: e.dst, edge: e });
      indeg.set(e.dst, (indeg.get(e.dst) || 0) + 1);
    });

    // Root candidates = declared start(s) + source nodes (nothing points at them).
    // Real graphs can have hundreds of orphan sources (assets nobody references),
    // so we DON'T show them all — keep every entry-kind node plus the top hubs by
    // out-degree, capped, so the opening view is the flow, not a wall of orphans.
    var cand = [];
    this.nodesById.forEach(function (n, id) {
      if (n.kind === "entry" || (indeg.get(id) || 0) === 0) cand.push(id);
    });
    cand.sort(function (a, b) { return (self.out.get(b) || []).length - (self.out.get(a) || []).length; });
    var roots = [], ROOT_CAP = 8;
    cand.forEach(function (id) { if (self.nodesById.get(id).kind === "entry") roots.push(id); });
    for (var ci = 0; ci < cand.length && roots.length < ROOT_CAP; ci++) {
      if (roots.indexOf(cand[ci]) < 0 && (self.out.get(cand[ci]) || []).length) roots.push(cand[ci]);
    }
    if (!roots.length && this.nodesById.size) roots = [cand[0] || this.nodesById.keys().next().value];
    roots.sort(function (a, b) { return (self.out.get(b) || []).length - (self.out.get(a) || []).length; });
    this.roots = roots;
    this._kidCache = new Map();
    this._autoExpand();                       // bounded "start here + first hops" view

    var badge = this.root.querySelector("#fg-count");
    if (badge) badge.textContent = this.nodesById.size + " nodes · " + this.edges.length + " links";
    this._controls();
    this.render();
  };

  // deduped out-neighbours, hub-first (highest out-degree). Cached per node.
  GraphViewer.prototype._kids = function (id) {
    if (this._kidCache.has(id)) return this._kidCache.get(id);
    var seen = {}, list = [], self = this;
    (this.out.get(id) || []).forEach(function (o) { if (!seen[o.to]) { seen[o.to] = 1; list.push(o.to); } });
    list.sort(function (a, b) { return (self.out.get(b) || []).length - (self.out.get(a) || []).length; });
    this._kidCache.set(id, list);
    return list;
  };

  // visible = roots + children of expanded nodes, but each expand reveals at most
  // CHILD_CAP kids and the whole set is bounded by HARD_MAX (ELK safety).
  GraphViewer.prototype._visible = function () {
    var vis = new Set(this.roots), stack = this.roots.slice(), self = this;
    while (stack.length && vis.size < HARD_MAX) {
      var id = stack.pop();
      if (!this.expanded.has(id)) continue;
      var kids = this._kids(id), shown = 0;
      for (var i = 0; i < kids.length && shown < CHILD_CAP && vis.size < HARD_MAX; i++) {
        if (!vis.has(kids[i])) { vis.add(kids[i]); stack.push(kids[i]); shown++; }
      }
    }
    return vis;
  };

  // greedily expand from the hubs until ~TARGET_VISIBLE boxes are shown; the rest
  // stay collapsed (+N). Handles graphs where "entry" isn't the real flow root.
  GraphViewer.prototype._autoExpand = function () {
    var exp = new Set(), vis = new Set(this.roots), q = this.roots.slice(), self = this;
    while (q.length && vis.size < TARGET_VISIBLE) {
      var id = q.shift();
      var kids = this._kids(id);
      if (!kids.length) continue;
      exp.add(id);
      var shown = 0;
      for (var i = 0; i < kids.length && shown < CHILD_CAP && vis.size < TARGET_VISIBLE; i++) {
        if (!vis.has(kids[i])) { vis.add(kids[i]); q.push(kids[i]); shown++; }
      }
    }
    this.expanded = exp;
  };

  // ---- render: ELK layout -> Drawflow nodes + wires + label overlay -------
  GraphViewer.prototype.render = function () {
    var self = this;
    var vis = this._visible();
    var nodeIds = Array.from(vis);
    var edges = this.edges.filter(function (e) { return vis.has(e.src) && vis.has(e.dst); });

    var elk = new ELK();
    var g = {
      id: "root",
      layoutOptions: {
        "elk.algorithm": "layered",
        "elk.direction": "RIGHT",
        "elk.spacing.nodeNode": "36",
        "elk.layered.spacing.nodeNodeBetweenLayers": "110",
        "elk.layered.spacing.edgeNodeBetweenLayers": "40",
      },
      children: nodeIds.map(function (id) { return { id: id, width: NODE_W, height: NODE_H }; }),
      edges: edges.map(function (e, i) { return { id: "e" + i, sources: [e.src], targets: [e.dst] }; }),
    };

    elk.layout(g).then(function (res) {
      var pos = {};
      (res.children || []).forEach(function (c) { pos[c.id] = c; });
      self._draw(nodeIds, edges, pos, vis);
    }).catch(function (err) {
      self._status("layout failed: " + err.message);
    });
  };

  GraphViewer.prototype._draw = function (nodeIds, edges, pos, vis) {
    var self = this;
    this._lastVisible = vis;
    this.editor.clear();
    this.dfId = new Map();
    this._nodeCenter = {};   // graph id -> {x,y} in flow coords (for label overlay)

    nodeIds.forEach(function (id) {
      var n = self.nodesById.get(id), p = pos[id] || { x: 0, y: 0 };
      var k = kindOf(n), kids = self._kids(id), hidden = 0;
      kids.forEach(function (t) { if (!vis.has(t)) hidden++; });
      var expandBtn = hidden
        ? '<button class="flow-node__more" data-id="' + escAttr(id) + '">+' + hidden + '</button>'
        : (self.expanded.has(id) && kids.length
            ? '<button class="flow-node__more open" data-id="' + escAttr(id) + '">−</button>' : "");
      var html =
        '<div class="flow-node" style="border-color:' + k.color + '">' +
          '<div class="flow-node__hd" style="background:' + k.color + '">' +
            '<span class="flow-node__ic">' + k.icon + '</span>' +
            '<span class="flow-node__kind">' + esc(k.word) + '</span>' + expandBtn +
          '</div>' +
          '<div class="flow-node__ttl" title="' + escAttr(n.label || id) + '">' + esc(niceLabel(n)) + '</div>' +
        '</div>';
      var dfid = self.editor.addNode(
        "n", 1, 1, Math.round(p.x), Math.round(p.y), "flow-df-node", {}, html
      );
      self.dfId.set(id, dfid);
      self._nodeCenter[id] = { x: p.x + NODE_W / 2, y: p.y + NODE_H / 2 };
    });

    // wires
    this._edgeMids = [];
    edges.forEach(function (e) {
      var a = self.dfId.get(e.src), b = self.dfId.get(e.dst);
      if (a == null || b == null) return;
      try { self.editor.addConnection(a, b, "output_1", "input_1"); } catch (x) { /* dup */ }
      self._edgeMids.push({ src: e.src, dst: e.dst, text: edgeText(e) });
    });

    // expand/collapse buttons (delegate; addNode html is now in the DOM)
    this.root.querySelectorAll(".flow-node__more").forEach(function (btn) {
      // stop mousedown so clicking the badge doesn't start a node drag
      btn.addEventListener("mousedown", function (ev) { ev.stopPropagation(); });
      btn.addEventListener("click", function (ev) {
        ev.stopPropagation(); ev.preventDefault();
        self._toggle(btn.getAttribute("data-id"));
      });
    });

    this._renderLabels();
    this._fit();
  };

  GraphViewer.prototype._toggle = function (id) {
    if (this.expanded.has(id)) this.expanded.delete(id); else this.expanded.add(id);
    this.render();
  };

  // ---- edge labels: divs INSIDE Drawflow's precanvas, so they inherit the
  //      exact pan/zoom transform (no math, no sync) and sit at the wire midpoint.
  GraphViewer.prototype._renderLabels = function () {
    var self = this, pc = this.editor.precanvas;
    pc.querySelectorAll(".flow-elabel").forEach(function (el) { el.remove(); });
    this._edgeMids.forEach(function (m) {
      var el = document.createElement("div");
      el.className = "flow-elabel";
      el.textContent = m.text;
      pc.appendChild(el);
      m.el = el;
    });
    this._reposLabels();
  };
  // live node centre (reads Drawflow's current pos so labels track dragging).
  GraphViewer.prototype._centerOf = function (id) {
    var dfid = this.dfId.get(id);
    try {
      var nd = this.editor.getNodeFromId(dfid);
      if (nd) return { x: nd.pos_x + NODE_W / 2, y: nd.pos_y + NODE_H / 2 };
    } catch (e) { /* fall through */ }
    return this._nodeCenter[id] || { x: 0, y: 0 };
  };
  GraphViewer.prototype._reposLabels = function () {
    if (!this._edgeMids) return;
    var self = this;
    this._edgeMids.forEach(function (m) {
      if (!m.el) return;
      var a = self._centerOf(m.src), b = self._centerOf(m.dst);
      m.el.style.left = ((a.x + b.x) / 2) + "px";
      m.el.style.top = ((a.y + b.y) / 2) + "px";
    });
  };

  // zoom about a screen anchor (default = viewport centre), keeping Drawflow state
  // consistent so pan/zoom keep working after any programmatic change.
  GraphViewer.prototype._zoomBy = function (factor, cx, cy) {
    var e = this.editor, host = this.root.querySelector("#fg-host").getBoundingClientRect();
    if (cx == null) { cx = host.width / 2; cy = host.height / 2; }
    var z0 = e.zoom, z1 = Math.min(Math.max(z0 * factor, 0.04), 3);
    e.canvas_x = cx - ((cx - e.canvas_x) / z0) * z1;
    e.canvas_y = cy - ((cy - e.canvas_y) / z0) * z1;
    e.zoom = z1; e.zoom_last_value = z1;
    e.precanvas.style.transform = "translate(" + e.canvas_x + "px," + e.canvas_y + "px) scale(" + z1 + ")";
  };

  // ---- zoom / fit toolbar -------------------------------------------------
  GraphViewer.prototype._controls = function () {
    var self = this, host = this.root.querySelector("#fg-controls");
    if (!host) return;
    host.innerHTML = "";
    var grp = document.createElement("div"); grp.className = "fg-group";
    grp.innerHTML = "<div class='fg-group-title'>View</div>";
    [["Fit", function () { self._fit(); }],
     ["＋", function () { self._zoomBy(1.2); }],
     ["－", function () { self._zoomBy(0.83); }],
     ["Reset drill", function () { self._autoExpand(); self.render(); }],
    ].forEach(function (b) {
      var btn = document.createElement("button");
      btn.className = "fg-btn"; btn.textContent = b[0]; btn.onclick = b[1];
      grp.appendChild(btn);
    });
    host.appendChild(grp);
    var hint = document.createElement("p"); hint.className = "fg-sub";
    hint.style.marginTop = "6px";
    hint.innerHTML = "drag a box to move it · drag the background to pan · scroll to zoom";
    host.appendChild(hint);
  };

  // ---- fit: translate so the graph sits in view ---------------------------
  GraphViewer.prototype._fit = function () {
    var self = this, xs = [], ys = [];
    Object.keys(this._nodeCenter || {}).forEach(function (id) {
      var c = self._centerOf(id); xs.push(c.x); ys.push(c.y);   // live positions (post-drag safe)
    });
    if (!xs.length) return;
    var host = this.root.querySelector("#fg-host").getBoundingClientRect();
    var minX = Math.min.apply(null, xs) - NODE_W, maxX = Math.max.apply(null, xs) + NODE_W;
    var minY = Math.min.apply(null, ys) - NODE_H, maxY = Math.max.apply(null, ys) + NODE_H;
    var z = Math.min(host.width / (maxX - minX), host.height / (maxY - minY), 1);
    z = Math.max(z, 0.04);
    var e = this.editor;
    e.zoom = z; e.zoom_last_value = z;
    e.canvas_x = (host.width - (maxX + minX) * z) / 2;
    e.canvas_y = (host.height - (maxY + minY) * z) / 2;
    e.precanvas.style.transform = "translate(" + e.canvas_x + "px," + e.canvas_y + "px) scale(" + z + ")";
    this._reposLabels();
  };

  // ---- selection detail ---------------------------------------------------
  GraphViewer.prototype._onSelect = function (dfid) {
    var gid = null; var self = this;
    this.dfId.forEach(function (v, k) { if (v === dfid) gid = k; });
    if (gid == null) return;
    var n = this.nodesById.get(gid);
    var d = this.root.querySelector("#fg-detail"); if (!d || !n) return;
    var k = kindOf(n), det = n.detail || {}, lines = [];
    lines.push("<h4>" + esc(n.label || gid) + "</h4>");
    lines.push("<div class='fg-kindtag' style='color:" + k.color + "'>" + k.icon + " " + esc(k.word) + "</div>");
    var outs = (this.out.get(gid) || []);
    if (outs.length) {
      lines.push("<div class='fg-group-title'>does</div><ul class='fg-outs'>");
      outs.slice(0, 40).forEach(function (o) {
        lines.push("<li>" + esc(edgeText(o.edge)) + " → <b>" + esc(niceLabel(self.nodesById.get(o.to))) + "</b></li>");
      });
      lines.push("</ul>");
    }
    Object.keys(det).forEach(function (key) {
      if (det[key] !== "" && det[key] != null) lines.push("<dt>" + esc(key) + "</dt><dd>" + esc(String(det[key])) + "</dd>");
    });
    d.innerHTML = lines.join("");
  };

  GraphViewer.prototype._status = function (m) {
    var s = this.root.querySelector("#fg-status"); if (s) s.textContent = m || "";
  };

  // ---- helpers ------------------------------------------------------------
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"]/g, function (c) {
    return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; }); }
  function escAttr(s) { return esc(s).replace(/'/g, "&#39;"); }

  window.AutopsyGraphViewer = GraphViewer;
  window.mountAutopsyGraph = function (rootSel, jsonUrl) {
    var root = document.querySelector(rootSel);
    var viewer = new GraphViewer(root);
    fetch(jsonUrl, { headers: { Accept: "application/json" } })
      .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
      .then(function (data) { viewer.load(data); })
      .catch(function (err) {
        var s = root.querySelector("#fg-status"); if (s) s.textContent = "failed to load graph: " + err.message;
      });
    return viewer;
  };
})();
