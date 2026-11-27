# nft-onchain-capture-design.md — first step toward "NFT holders in VMs"

**Status:** design · **Date:** 2026-07-30 · **For:** `artwork-autopsy` (new capability) + `wbc` replay backend (rvmc)
**Reads:** the existing revival-contract + `wbc` (wayback-cache-proxy) model · **Companion:** conservation dossier is Heiss's `media-art-conservation` skill (`git.zkm.de/MuTech/ai/agent-skills/nft-preservation`)

---

## 0. Scope of *this* step

The long-term goal is to fold NFT-based works into the vmctl pipeline: a baked VM that **holds** an NFT work — renders it authentically, offline, forever, on dedicated exhibition HW — the same `autopsy → rvmc → evmctl` arc used for a Director projector or a Max patch.

Almost all of that arc already exists. This doc scopes only the **two new pieces** that unlock the rest:

1. **autopsy — on-chain identity capture.** A deterministic capability that resolves a token to its ground-truth (contract → tokenURI → metadata → asset chain) and records it as a revival contract, so the agent can judge what is *authored* vs *commodity infrastructure*.
2. **wbc — decentralized-asset + chain-RPC replay backend.** Generalize the existing `wbc` proxy (today: `cache → wayback(web.archive.org)`) to also serve **locally-pinned IPFS/Arweave** content and to **replay/mock the chain RPC** the piece calls, so the VM renders with zero live network.

Everything downstream — the frozen-browser golden, `rvmc` bring-up, `evmctl` bake → ready-snapshot → ship — reuses the current machinery unchanged. That is the point of starting here.

**Explicitly out of scope for this step** (see §6): token *custody* (no wallets/keys in exhibition VMs), the generative-vs-snapshot fork, and live-backend works. Those are decisions, not plumbing, and the dossier layer owns them.

---

## 1. What an NFT work actually is (the layered model)

An NFT artwork is a **web/generative artwork plus two provenance layers**. Autopsy's existing web track already handles the third. Separating the layers is the whole design:

```
LAYER A  IDENTITY     on-chain: chain-id · contract address · tokenId · standard (ERC-721/1155,
                      Tezos FA2/TZIP-12, Metaplex) · owner/provenance · tokenURI()  (or on-chain
                      metadata). This is the AUTHENTICITY ANCHOR. Captured, never executed.

LAYER B  ASSET        what tokenURI resolves to: metadata JSON  →  image/animation_url/
                      artifactUri/… → the actual bytes. Lives on ipfs:// · ar:// · data: ·
                      https:// · on-chain (SSTORE2/base64). This is what must be PINNED.

LAYER C  RENDERER     the browser + library versions that turn LAYER B into the shown work
                      (p5.js @ vX, three.js @ vY, a fxhash/Art Blocks bootstrap, a plain <img>).
                      This is COMMODITY — the same "bound + subtract" subtraction autopsy
                      already does for runtimes.
```

The authored work is Layer B (the token's asset/script) anchored by Layer A. Layer C is commodity to be identified and frozen, not preserved as authorship. This is the exact `deterministic_owns_ground_truth` + commodity-prevalence doctrine already in autopsy, extended one hop onto the chain.

---

## 2. Design principles (anchored to the existing model)

1. **Deterministic owns ground truth.** Resolving the token (contract call, tokenURI fetch, metadata parse, asset hash) is deterministic extraction emitting `Finding` objects. The agent *judges* (authored vs commodity, which asset is the work, whether a live call is essential) — it does not invent the chain facts. Same split as every other track.
2. **Capture, never transact.** Autopsy reads chain state read-only (a public RPC or an indexer). It never signs, never holds keys, never moves a token. Identity capture ≠ custody (§6).
3. **Pin, never depend.** Every Layer-B byte is copied into local ground-truth (content-addressed). Exhibition-time rendering must not touch a live IPFS gateway, Arweave node, or RPC — that is renderer rot waiting to happen. The offline guarantee is a hard requirement, not a nicety.
4. **One artwork, several sources is normal.** A token routinely fans out: metadata on IPFS, `image` on Arweave, an `animation_url` HTML that pulls three CDN libs and makes two RPC `eth_call`s at runtime. The capture walks the whole graph — reusing the run-graph cartographer — and every edge becomes a pinnable/replayable node.
5. **The revival contract is the interface.** The capture's output is a per-source revival contract (the existing `trigger / method / request / expected_response / archive-ground-truth` shape), just with new `source_tool`s for chain and content-addressed transports. `wbc` consumes those contracts; nothing bespoke crosses the boundary.

---

## 3. autopsy capability — on-chain identity capture

### 3.1 Input

Any of: an explicit `{chain, contract, tokenId}` (conservator- or KB-supplied), a marketplace/token URL the web track already discovers (OpenSea/fxhash/objkt/Art Blocks), or a `tokenURI`/`ipfs://`/`ar://` reference surfaced as a dead-ended `file-reference`/network finding during a normal web autopsy. NFT capture is a **track that the cartographer routes into**, not a separate mode — consistent with `cartographer-all-tracks`.

### 3.2 The resolver ladder (deterministic, ordered)

```
STEP 1  IDENTIFY      normalize to (chain-id, contract, tokenId, standard). Standard by ABI/
                      interface probe (ERC-165 supportsInterface) or chain namespace (evm/
                      tezos/solana). conf=HIGH when the interface confirms; MEDIUM on URL-shape.

STEP 2  RESOLVE URI   read-only call: EVM tokenURI(id)/uri(id) · FA2 token_metadata · Metaplex
                      metadata PDA. Handle on-chain metadata (data:application/json;base64,
                      SSTORE2) with NO external fetch. Record raw return as ground-truth.

STEP 3  FETCH META    resolve the URI via the SAME transports as Layer B (below), parse the
                      metadata JSON. Extract every asset pointer: image · image_url ·
                      animation_url · artifactUri · displayUri · assets[] · media[].

STEP 4  WALK ASSETS   for each asset pointer, resolve transport and PIN the bytes; if the asset
                      is HTML/JS (generative), hand it to the web run-graph cartographer, which
                      discovers its runtime libs (Layer C) and its live calls (CDN + RPC).

STEP 5  PROVENANCE    read-only: current owner, mint tx, transfer history hash, creator/royalty
                      (EIP-2981) — the identity attestation. Captured for the dossier, not the VM.
```

Transport resolution (shared by steps 3–4), each producing a revival contract:

| pointer scheme | source_tool | pinned as | replayed by (§4) |
|---|---|---|---|
| `ipfs://CID` / gateway URL | `ipfs_resolve` | CID → bytes (verify multihash) | wbc ipfs backend |
| `ar://TXID` | `arweave_resolve` | txid → bytes | wbc arweave backend |
| `data:` / on-chain | (inline) | decoded bytes | served inline, no backend |
| `https://` (CDN lib, live API) | existing web/wayback | archive snapshot | wbc wayback backend |
| runtime `eth_call`/`view` | `chain_replay` | (call → return) map | wbc chain-replay backend |

### 3.3 What the agent judges (not the tools)

- **Which asset is the work** when a token exposes several (thumbnail vs full vs interactive) — the same authored-vs-commodity call.
- **Whether a runtime chain call is essential or decorative** — e.g. a generative piece that reads its own `tokenId` seed via `eth_call` (essential → must be replayed) vs one that polls floor price for a gimmick (droppable). This is the network-scope gate applied to RPC.
- **Generative function vs realized output** (§6.2) — flagged for the conservator, never auto-decided.

### 3.4 Output

A `token-identity` finding bundle + a set of revival contracts covering Layers A/B and any essential runtime call, plus the pinned content-addressed store. This is exactly what `rvmc` and `wbc` already know how to consume, and exactly the structured input Heiss's `dossier` / `risk-assessment` commands turn into a Werkdossier (§5).

---

## 4. wbc backend — decentralized-asset + chain-RPC replay

`wbc` today is a MITM proxy: `cache(redis) → wayback(web.archive.org)` at a target date, injected into the guest as the browser's HTTP(S) proxy with a trusted MITM root CA (a Japanese Director net-art work runs on exactly this). The generalization is **additional backends selected per-request by scheme**, all served from the local pinned store — no code path reaches the live internet at exhibition time.

```
                         ┌─ https://…        → wayback backend        (existing)
guest browser → wbc MITM ┼─ ipfs:// gateway  → ipfs backend  (CID→pinned bytes, multihash-checked)
   (proxy + root CA)     ┼─ ar:// | arweave  → arweave backend (txid→pinned bytes)
                         └─ JSON-RPC POST     → chain-replay backend (method+params → recorded return)
```

- **IPFS/Arweave backends.** Resolve a gateway-style request (`https://ipfs.io/ipfs/CID`, `ipfs://CID`, `.../CID/path`) or native scheme to bytes from the pinned store, verifying the content hash. Miss = hard 404 (fail-closed, never fall through to a live gateway) so rot is impossible and detectable in the prove-it-runs step.
- **chain-replay backend.** Intercept JSON-RPC (`eth_call`, `eth_getStorageAt`, `getAccountInfo`, Tezos views) and answer from the recorded `(method, normalized-params) → return` map captured in §3. Unknown call in `strict` mode = 404 (surfaces a missed essential call during proving); in `lenient` mode = a typed default. Same posture as the wayback `follow_redirects` policy — bounded, logged, no silent live egress.
- **Reuse, don't rebuild.** Redis cache, MITM CA install, header-bar/landing-page, config-reload-over-redis are all already there. This is a backend dispatcher in front of them, not a new proxy.

The offline guarantee is the whole value proposition: a baked NFT-holder VM has **no dependency on a gateway, node, or chain being alive** at exhibition time — the failure mode that kills most NFT display today.

---

## 5. How it flows through the pipeline

```
autopsy                         rvmc                          evmctl
─────────                       ──────                        ──────
capture on-chain identity   →   frozen-browser golden     →   bake → boot → prove renders
resolve + PIN Layer B       →   + wbc (ipfs/ar/chain           → ready-snapshot (work already
walk generative (Layer C)   →     backends, pinned store        rendering) → ship to dedicated HW
emit revival contracts      →     mounted, proxy injected)  →   = the "NFT holder" appliance
        │
        └─ structured findings (identity, provenance, asset chain, risks)
                 │
                 ▼
        Heiss's media-art-conservation skill → /dossier, /risk-assessment → Werkdossier
```

Two clean handoffs, both already the shape autopsy emits: revival contracts → `rvmc`/`wbc`; structured findings → the conservation dossier. The VM holds the *rendered work + proof of what it is*; the dossier holds the *identity, provenance, and conservation decisions*.

---

## 6. Scope boundaries (decisions, not code)

### 6.1 Custody is out
Autopsy captures the *identity/provenance* of the token. It does **not** put a wallet, private key, or the transferable token into an exhibition VM. A stolen exhibition appliance must not be a stolen artwork. The "holder" holds the *work and its attestation*, never the asset in the custody sense. Non-negotiable.

### 6.2 Generative: function vs snapshot
A generative work (Art Blocks / fxhash) is a *function* seeded by on-chain data. Preserving the **function** means replaying its seed inputs (`chain_replay` covers the `tokenId`/hash reads) and freezing the library at its pinned version — the piece re-renders. Preserving a **snapshot** means capturing one realized output as a video/still. These are different works with different risk profiles; the capture flags the fork, the conservator (via Heiss's `generative-snapshot-strategy` reference) decides. Autopsy never auto-picks.

### 6.3 Live-backend works
Some tokens render server-side or call an oracle/evolving contract. Those cannot be frozen without loss; capture records *that* they do (the network-scope gate already flags high-endpoint pieces) and surfaces it as a preservation risk rather than pretending completeness. Honest partial over false whole — the standing autopsy discipline.

---

## 7. Smallest buildable slice

Milestone the work so each step proves on a real token before the next:

1. **EVM read-only capture, static asset.** `identify → tokenURI → metadata → single ipfs image`, pinned, revival contracts emitted. Target: a plain ERC-721 image NFT. No renderer, no chain-replay. Proves the resolver ladder + IPFS pin end-to-end.
2. **wbc ipfs backend + prove-it-renders.** Serve the pinned CID through `wbc`, boot the frozen-browser golden, confirm the `<img>`/metadata renders fully offline (proxy-injected, live IPFS blocked at the host to *prove* no leakage).
3. **Generative + chain-replay.** An `animation_url` HTML that reads `tokenId` via `eth_call` and pulls one CDN lib: cartographer walks Layer C, `chain_replay` records the seed call, wayback backend pins the lib. Proves the full three-backend path.
4. **Dossier handoff.** Feed the structured findings into Heiss's `/dossier` + `/risk-assessment`; confirm the two skills compose without a bespoke adapter.

Slice 1 is a few deterministic tools (`identify`, `tokenURI resolve`, `ipfs_resolve`, `metadata parse`) plus revival-contract emission — no new architecture, just new `source_tool`s under the existing model. Everything after reuses machinery that already ships.

---

## 8. Open questions

- **Chain read transport for capture-time.** Public RPC (rate-limited, can vanish) vs a run-through an indexer (Reservoir/Alchemy/TzKT) vs a local archive node. Capture is one-time and off-box, so a pinned indexer response is acceptable — but which, and how is *its* answer attested?
- **CID/txid drift.** IPFS `image` can be a directory or carry a path; Arweave has manifests. The pinner must capture the *exact* resolved bytes the metadata points at, path and all, and hash-verify — define the canonicalization.
- **Multi-chain reach.** Slice 1 is EVM. Tezos (FA2/TZIP-12, common in the art world) and Solana/Metaplex are second — the `standard` abstraction in §3.1 must not bake in EVM assumptions.
- **Ownership of the `wbc` chain-replay backend.** `wbc` build source is not yet git-committed (per the Director net-art revival); committing it is a prerequisite to adding backends. Coordinate.
- **Coordination with Daniel Heiss.** The dossier layer is his repo. The handoff contract (what findings shape his commands expect) should be agreed before slice 4, ideally co-designed.
