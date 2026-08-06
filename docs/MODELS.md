# AI Model / MCP / Framework Catalog — artwork-autopsy

**Status:** research catalog · **Date:** 2026-06-23 · loop-pattern sections updated 2026-07-19
**For:** the `artwork-autopsy` standalone module (born-digital-art analysis service).
**Context doc:** [`design/agentic-investigation-design.md`](design/agentic-investigation-design.md) — the shipped **analyst session loop** (the June "Phases 0–5 static↔think↔reflect" pipeline is superseded; see `DESIGN.md`'s status banner).
**Capabilities → tiers today** (`ai/tiers.py`): `CLASSIFY` → **fast** · `NAVIGATE` → **fast** · `INVESTIGATE` (the analyst) → **fast** · `REFLECT` (understand narration) → **think** · `VISION` → **vision** · `CODE` → **code**. Aliases: `analysis/fast` · `analysis/think` · `analysis/vision` · `analysis/code`.

All model access is via **LiteLLM** (OpenAI-compatible `/v1`). The module runs **standalone** (bundle its own LiteLLM + models) **or** fleet-embedded (point at the fleet gateway). Ethos: **access-first, "use any tool, make it run again"** — not precious preservation. So this catalog leans **self-hostable open weights** for reproducibility/offline, while listing strong API fallbacks per job.

> **Fleet note.** The fleet already exposes ~21 GWDG/SAIA (`zkm/gwdg-*`) open-weight models behind LiteLLM (academic GPU provider, OpenAI-compatible "SAIA" endpoint) plus a few commercial passthroughs (Claude Sonnet 4.6, GPT-5.x). These are zero-ops API options for any tier below — cited inline as **[GWDG]**. Source: https://docs.hpc.gwdg.de/services/ai-services/chat-ai/models/index.html · https://docs.hpc.gwdg.de/services/ai-services/saia/index.html

---

## 0. TL;DR — recommended starting stack

| Slot | Pick | Why (one line) |
|---|---|---|
| **`analysis/fast`** | **Qwen3-30B-A3B-Instruct-2507** (MoE, 3.3B active) — open · [GWDG] | Near-30B quality at 3B-active cost, 262K ctx; classify/summarize file trees; one 24GB GPU @ Q4. API fallback: `gemini-2.5-flash-lite` / `claude-haiku-4-5`. |
| **`analysis/think`** | **Claude Opus 4.8 / Sonnet 4.6** (API, [GWDG passthrough]) **· open: gpt-oss-120b / Qwen3-32B** | Frontier reasoning + adaptive thinking for the REFLECT capability (understand-doc narration/synthesis); open fallbacks for offline fleets (gpt-oss-120b fits one 80GB GPU). |
| **vision** | **Gemma 4 12B/31B-it** [GWDG] / **Qwen3-VL-8B** (open) · API: **Claude Opus 4.8 / Gemini** | Read on-screen text/UI, "does it render", identify assets; Gemma = clean Apache OCR, Qwen3-VL = GUI agent. (Avoid Llama-3.2-Vision — EU license.) |
| **code** | **Qwen3-Coder-30B-A3B-Instruct** [GWDG] (open) · API: **Claude Sonnet 4.6 / Opus 4.8** | Decompiled C, scripts, configs, binary-structure reasoning; 262K ctx, one 24GB GPU. |
| **MCP tools** | **GhidraMCP** (RE) + **filesystem** + **shell/command-runner** + **binwalk/format** + **memory/RAG** | Decompile/xref legacy PE/ELF; walk/extract; run characterization binaries; carry KB across rounds. |
| **framework** | **PydanticAI** (primary) · **PocketFlow / Atomic Agents** (lightweight runner-up) | LiteLLM-native, typed, MCP client; carries the shipped **analyst tool loop** (`ai/investigate/loop.py`: one agent + domain tools + an optional `UsageLimits` runaway backstop). ("pi framework" turned out to be JS — see §3.) |

(Full rationale below; the deeper write-up of each slot follows.)

---

## 1. Models by job / tier

**LiteLLM reachability primer.** LiteLLM fronts 100+ providers in OpenAI format. Anthropic / OpenAI / Gemini-Vertex / DeepSeek / xAI-Grok / Mistral / NVIDIA-NIM are **native** integrations; any self-hosted OpenAI-compatible backend (**vLLM**, **Ollama**, **TGI**) is reached with the generic `openai/<id>` prefix. Vision/PDF inputs work via `image_url` + `supports_vision: true`; the router does load-balancing + fallbacks (good for tier aliases). Docs: https://docs.litellm.ai/docs/providers · https://docs.litellm.ai/docs/providers/openai_compatible · https://docs.litellm.ai/docs/completion/vision

**Fleet [GWDG].** ~21 GWDG/SAIA open-weight models sit behind the academic OpenAI-compatible endpoint `https://chat-ai.academiccloud.de/v1` (bearer auth), wired into LiteLLM as `openai/<id>` (lowercase-hyphenated IDs, e.g. `qwen3-30b-a3b-instruct-2507`). The live `GET /v1/models` list rotates — reconcile names at deploy. Source: https://docs.hpc.gwdg.de/services/ai-services/saia/index.html · https://docs.hpc.gwdg.de/services/ai-services/chat-ai/models/index.html

**VRAM rule of thumb:** FP16 ≈ 2 GB/param, Q8 ≈ 1 GB/param, Q4 ≈ 0.5 GB/param, + ~15–30% KV/overhead. MoE: total params = resident VRAM, **active** params drive speed.

**Currency caveat:** several families iterated past the brief's named versions; current confirmed IDs reported below, superseded ones flagged. Re-verify at deploy: exact Gemini-Pro-thinking ID, whether GLM-5.x weights are open-released vs GLM-4.6, and the live GWDG list.

### 1.1 FAST tier — classify/summarize file trees + gathered facts

*Open / self-hostable*

| Model | Open/API | Size · VRAM | Strengths | LiteLLM | Why it fits |
|---|---|---|---|---|---|
| **Qwen3-30B-A3B-Instruct-2507** ⭐ [GWDG] | Apache-2.0 | MoE 30.5B / **3.3B active** · Q4 ~18–22 GB (one 24GB 4090), Q8 ~32–36 GB · 262K ctx | Near-30B quality at 3B-active compute → high throughput/FLOP | vLLM/Ollama; [GWDG] API | Best open FAST pick ≥24GB — dense-8B latency, bigger-model quality |
| **Qwen3-4B / 8B-Instruct-2507** | Apache-2.0 | 4B Q4 ~3 GB / 8B Q4 ~6 GB | Strong per-param instruction-follow, thinking toggle (OFF for speed) | vLLM/Ollama | Many concurrent on one card; great file-tree classifier |
| **Gemma 3 4B / 12B-it** | Gemma | 4B Q4 ~3 GB / 12B Q4 ~8–9 GB | Best quality-per-GB small; **native vision** bonus, 140+ langs | Ollama/vLLM | Vision helps screenshot/tree thumbnails |
| **Llama 3.2 1B / 3B** | Llama | 1B Q4 ~1 GB / 3B Q4 ~2.5 GB | Edge/CPU, huge tooling ecosystem | vLLM/Ollama, Groq/Bedrock native | Cheapest, highest-volume classification |
| **Ministral 8B** | open | Q4 ~5.5–6.5 GB | Built for low-latency edge | Mistral native / vLLM | True FAST Mistral (Mistral Small 3.2-24B is mid-tier) |
| **Phi-4-mini-instruct** | MIT | 3.8B · Q4 ~2.5–3 GB | Accuracy-dense reasoning for the size | vLLM/Ollama | Low-VRAM dense classifier |

*API*

| Model | Price · ctx | Strengths | LiteLLM | Why it fits |
|---|---|---|---|---|
| **claude-haiku-4-5** | $1/$5, 200K | Fast, tool use, prompt caching, structured output | `anthropic/` | Anthropic's speed/cost tier for "classify this" |
| **gpt-5-nano / 5.4-nano** | ~$0.20/$1.25 | High-volume summarize/classify | `openai/` | Cheapest in OpenAI lineup |
| **gemini-2.5-flash-lite** | **$0.10/$0.40**, 1M | Cheapest high-context API | `gemini/` | Classify huge file trees in one shot |
| **deepseek-v4-flash** | **$0.14/$0.28**, 1M, cache-hit $0.0028 | Lowest raw cost/token, JSON+tools | `deepseek/` | Best cost-per-token for bulk summarization |

Cards: https://huggingface.co/Qwen/Qwen3-30B-A3B-Instruct-2507 · https://huggingface.co/microsoft/Phi-4-mini-instruct · https://ai.google.dev/gemma/docs/core/model_card_3 · https://ai.google.dev/gemini-api/docs/pricing · https://api-docs.deepseek.com/quick_start/pricing

### 1.2 DEEP / THINKING tier — planning, entry-point detection, deep analysis, preflight

*Open / self-hostable*

| Model | Size · VRAM | Strengths | LiteLLM | Why it fits |
|---|---|---|---|---|
| **gpt-oss-120b** ⭐ [GWDG] | MoE 116.8B / 5.1B active, MXFP4 **~61 GB → one 80GB GPU** | Near-o4-mini reasoning, adjustable effort, tool use | vLLM/Ollama native; [GWDG] API | **Best deep reasoning that fits one card** |
| **gpt-oss-20b** | MoE 20.9B / 3.6B active, MXFP4 **~13 GB → 16GB** | ~o3-mini class | vLLM/Ollama | Deep reasoning on a laptop-class GPU |
| **Qwen3-32B** | dense 32.8B · Q4 ~20 GB (one 24GB) | True thinking mode, hybrid toggle | vLLM/Ollama | Deep tier on one workstation GPU |
| **Qwen3-235B-A22B-Thinking-2507** | MoE 235B / 22B active · Q4 ~130–150 GB | SOTA open thinking, agentic | Vertex/vLLM | Frontier open reasoning, cheap to serve (22B active) |
| **DeepSeek-R1-0528 / V3.2** | MoE 671–685B / 37B active · Q4 ~380–400 GB (multi-GPU) | Reference long-CoT | `deepseek/` + self-host | Heaviest open deliberate reasoner |
| **GLM-4.6** | MoE 357B / ~32B active · Q4 ~180–200 GB | Tool-integrated reasoning, strong agentic coding | z.ai / vLLM | Strong open agentic reasoner (note: GWDG lists **GLM-4.7**) |
| **Llama-3.1-Nemotron-Ultra-253B** | 253B · Q4 ~135 GB (8×H100) | Beats R1, thinking on/off | NVIDIA NIM native / vLLM | If already in NIM stack |

> Note: **QwQ-32B is superseded** by Qwen3-30B-A3B / Qwen3-32B (keep only for legacy). No Llama 4 *reasoning* model.

*API* — **claude-opus-4-8** (top capability, adaptive thinking + `effort` knob; $5/$25, 1M ctx) / **claude-sonnet-4-6** ($3/$15, 1M) — `anthropic/`. **GPT-5.4 Thinking / Pro** — `openai/`. **gemini-2.5-pro** (thinking budget 0–32K, 1M; 3.x Pro reported — verify ID) — `gemini/`/`vertex_ai/`. **Grok 4.3** (reasoning-first, 1M, $1.25/$2.50, "Heavy" multi-agent) — `xai/`. **For `analysis/think` the entry-point + reflection reasoning is the hardest step — favor Opus 4.8 (adaptive thinking) when API budget allows; gpt-oss-120b for fully-offline.**

Cards: https://openai.com/index/introducing-gpt-oss/ · https://huggingface.co/openai/gpt-oss-120b · https://huggingface.co/Qwen/Qwen3-235B-A22B-Thinking-2507 · https://huggingface.co/zai-org/GLM-4.6 · https://huggingface.co/nvidia/Llama-3_1-Nemotron-Ultra-253B-v1

### 1.3 VISION / multimodal — screenshots, rendered output, on-screen text/UI, asset ID

*Open / self-hostable* (all serve behind vLLM/Ollama via OpenAI `image_url`, `supports_vision: True`)

| Model | Size · VRAM | Strengths | Why it fits |
|---|---|---|---|
| **Gemma 4 12B / 31B-it** ⭐ [GWDG: Gemma-4-31B, InternVL3.5-30B] | 12B Q4 ~7 GB | **Apache-2.0**, tuned for document/PDF/screen/UI, charts, OCR, handwriting | Strongest open OCR/UI reader with clean license — top ZKM self-host |
| **Qwen3-VL-8B-Instruct** (supersedes Qwen2.5-VL) | ~9B Q4 ~6–7 GB; MoE 30B-A3B/235B variants | **Visual Agent** — operates GUIs, recognizes UI elements + functions; OCR 32 langs robust to blur/tilt; 256K ctx | Best open UI/screenshot agent ("does it render?", read on-screen text) |
| **MiniCPM-V 4.5** | ~8.7B Q4 ~6–7 GB | Leading OCRBench, SOTA OmniDocBench PDF | Best open OCR/document at one-24GB (vLLM ≥0.10.2, `--trust-remote-code`) |
| **InternVL3.5-8B/14B** [GWDG: 30B-A3B] | Q4 ~7–9 GB; Flash cuts visual tokens ~50% | Doc/chart/OCR + GUI-agent | Token-efficient high-volume screenshot passes |
| **Molmo2-8B** (Apache-2.0) | ~9B Q4 ~6–7 GB | **Pointing/grounding** — emits 2D coords for "where is X", UI element location | The grounding specialist — complements OCR-first models |
| **Pixtral-12B** (Apache-2.0) | ~12B Q4 ~8–10 GB | OCR/charts/docs, variable-resolution, multi-image | Mid-tier OCR on one 24GB, clean license |

> **Avoid at ZKM:** **Llama 3.2 Vision** (Meta license **bars EU-domiciled entities** from multimodal + deprecating) and **Pixtral Large** (non-commercial research license).

*API* — **claude-opus-4-8 / sonnet-4-6 / haiku-4-5** all vision-native; Opus 4.7+ tripled image resolution → best for ambiguous screenshots — `anthropic/` [GWDG: Sonnet 4.6]. **gpt-5.5** (unified text/image/video, strong computer-use) / **gpt-5.4-mini** cheap OCR — `openai/`. **gemini-3.5-flash** (high-throughput reader) / **gemini-3-flash-preview** (zoom/crop tiny UI text) / **gemini-3.1-pro** (hardest docs) — `gemini/`. *(Avoid `*-image-preview` IDs — those generate, not read.)*

Cards: https://huggingface.co/collections/Qwen/qwen3-vl · https://ai.google.dev/gemma/docs/core/model_card_4 · https://huggingface.co/openbmb/MiniCPM-V-4_5 · https://internvl.github.io/blog/2025-08-26-InternVL-3.5/ · https://github.com/allenai/molmo2 · https://huggingface.co/mistralai/Pixtral-12B-2409

### 1.4 CODE / specialized — decompiled code, scripts, config, binary-structure reasoning

*Open / self-hostable*

| Model | Size · VRAM | Strengths | Why it fits |
|---|---|---|---|
| **Qwen3-Coder-30B-A3B-Instruct** ⭐ [GWDG] | MoE 30.5B / **3.3B active** · Q4 ~18–24 GB (one 24GB) · 262K ctx | Best open agentic coding at small-model inference cost | **Default CODE-tier brain** for repo/binary-layout reasoning |
| **Qwen3-Coder-480B-A35B** | MoE 480B / 35B active · multi-GPU | ~Claude Sonnet 4 class | Heavyweight if hardware allows (OpenRouter/NVIDIA API) |
| **Qwen2.5-Coder 7B/14B/32B** | 7B Q4 ~5 GB / 32B Q4 ~18–20 GB | Broadest size ladder, strong FIM, 128K ctx | Fast triage (7B/14B); 32B for hard cases |
| **DeepSeek-Coder-V2-Lite** | MoE 16B / 2.4B active · Q4 fits 24GB | 338 languages, 128K ctx | Cheap high-volume script/config classify |
| **Mamba-Codestral-7B** (Apache-2.0) | 7.3B Q4 ~5 GB | Linear-time — suits very long decompiled dumps | Long-listing/large-binary context (needs `mamba-ssm`) |
| **StarCoder2 3B/7B/15B** | 15B Q4 ~9 GB | **600+ languages**, permissive-ish | Obscure/legacy syntaxes (older/weaker than Qwen2.5-Coder) |

> Codestral 25.x is weights-gated (enterprise/API, not free download). GWDG carries **Devstral 2 123B** + a separate **CoCo AI** code-completion service rather than a literal "Codestral."

*API* — **claude-sonnet-4-6** (~79.6% SWE-bench, value workhorse) / **claude-opus-4-8** (hardest agentic) — `anthropic/`. **GPT-5.5 / 5.5-pro**, coding-specialized **GPT-5.2-Codex** — `openai/`. DeepSeek + Mistral Codestral hosted — native LiteLLM, cheaper/token. **Claude is the strongest at decompiled-code + binary-structure reasoning — keep it the escalation target for `code`.**

Cards: https://huggingface.co/Qwen/Qwen3-Coder-30B-A3B-Instruct · https://qwenlm.github.io/blog/qwen2.5-coder-family/ · https://huggingface.co/deepseek-ai/DeepSeek-Coder-V2-Lite-Instruct · https://huggingface.co/mistralai/Mamba-Codestral-7B-v0.1 · https://github.com/bigcode-project/starcoder2

### 1.5 FINE-TUNING — classify legacy-art file types → runtimes (flagged HEAVY)

**Survey off-the-shelf FIRST — the real cost is data curation, not training.** The signal here (extension / magic-bytes / dir layout → runtime: `.swf`→Ruffle, `.dcr`→Director/Shockwave, `.pde`→Processing) is highly structured. Start with:
1. **Deterministic lookup layer** — curated ext→runtime table + magic-byte DB (`libmagic`/`file`, or **PRONOM/Siegfried** — already in the plan's Phase 1). This handles most cases for free and stays trivially updatable.
2. **Few-shot LLM** (`analysis/fast` Qwen3-8B/Gemma-3-12B, or API) for the ambiguous long tail.

**Fine-tune only** once you have **~hundreds–few-thousand labeled examples** and need cheap, consistent, high-volume **on-prem** structured output (literature: fine-tuned small LLMs beat zero-shot generative on text classification, crossover ~800+ examples — arXiv:2406.08660, 2412.13859; quality > quantity).

- **Base models** (small suffices for a closed-label classifier): Llama-3.2-**1B/3B**, Gemma-3-**1B/4B**, Qwen3-**1.7B/4B**. A 1–4B fits **QLoRA in 4–8 GB**, trainable in an afternoon.
- **Tooling:** **LoRA/QLoRA** (PEFT) · **Unsloth** (~2× faster, ~70% less VRAM, easiest single-GPU) · **Axolotl** (YAML-config, repeatable) · **HF TRL** (`SFTTrainer`, unified SFT/DPO/GRPO).
- **Serving behind LiteLLM:** vLLM multi-LoRA (`--enable-lora`, adapters swapped per request → `openai/`) or merge→GGUF→Ollama (`ollama/`). Slots into the same routing config as the API tiers.

Docs: https://unsloth.ai/docs/ · http://docs.axolotl.ai/docs/lora_optims.html · https://huggingface.co/docs/trl/sft_trainer · https://docs.vllm.ai/en/latest/features/lora/ · https://github.com/huggingface/peft

---

## 2. MCP tool-servers to plug in

The engine calls its preservation binaries **in-process** (the plan, §4) — MCP is for the **agentic RE layer**: decompile/disassemble legacy executables, walk/carve archives, drive arbitrary shell tools, carry the KB across rounds. Stars/dates verified mid-2026.

### 2.1 Ghidra MCP — the key category (decompile legacy PE/ELF/Mach-O)

| Server | Repo | Maturity | What it exposes | Fit |
|---|---|---|---|---|
| **pyghidra-mcp** ⭐ recommended | https://github.com/clearbluejar/pyghidra-mcp | ~363★, v0.2.2 (May 2026), PyPI (`pip install pyghidra-mcp`), Docker, CI, tests — **beta but built for automation** | Headless decompile (batch, w/ callees/xrefs/strings), xrefs, **semantic vector search over decompiled code via ChromaDB**, regex symbol search, imports/exports/strings, Mermaid call-graphs, read raw bytes, rename, set types/prototypes/comments, multi-binary project import | **Best fit for the autonomous loop** — runs headless, treats the *whole project (many binaries)* as the unit, no GUI babysitting. Built-in semantic search doubles as cross-round KB recall. Inherits Ghidra's loaders (PE/ELF/Mach-O/COFF/raw + many CPUs) — exactly right for obscure legacy art binaries. |
| **GhidraMCP** (LaurieWired) | https://github.com/LaurieWired/GhidraMCP | **~9.3k★**, v1.4 (Jun 2025) — by far the most adopted, de-facto reference; hobby/community | decompile, disassemble, list methods/classes/imports/exports, search functions, rename, comments, xrefs, strings, segments | Drives a **GUI Ghidra instance** (one binary at a time). Best when a conservator keeps Ghidra open; weaker for unattended fleet runs. |
| **GhydraMCP** (starsong) | https://github.com/starsong-consulting/GhydraMCP | ~266★, v2.2.0-rc (Feb 2026), active | Fork of LaurieWired + **multi-instance** (up to 256 parallel Ghidra), HATEOAS REST, full type/struct manipulation, `ghydra` CLI, Ghidra 11.x/12.x | More feature-rich but still GUI-instance-based; MCP bridge being deprecated for CLI-first. |
| bethington/ghidra-mcp · johnzfitch/pyghidra-lite | (links in §4) | smaller/newer | "200+ tools" / token-efficient lite (Swift/ObjC/Hermes niche) | Experimental — verify before depending. pyghidra-lite useful if artworks include mobile/Mach-O. |

**Free non-Ghidra RE second opinion:** **radare2-mcp** (radareorg, official, native C, `r2pm -ci r2mcp`) — disasm, decompile, ESIL emulation, IOC/import/string extraction, packer-signature checks, structured JSON. Low overhead; excellent fast complement. **IDA Pro MCP** (mrexodia, ~9.6k★, v1.4.0 Oct 2025, Hex-Rays plugin repo) is the most polished — headless via `idalib`, type inference, patching, debugger — but needs a **paid IDA Pro 8.3+** license; only worth it if licensed (Ghidra/r2 cover the same ground free).

### 2.2 Filesystem MCP

- **Official `@modelcontextprotocol/server-filesystem`** — https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem — Anthropic/MCP reference, actively maintained, MIT. Read text (full/ranges), **read media as base64+MIME** (handy for art assets), write, line-edits with diff, move, metadata, search; sandboxed to allowed dirs. Solid baseline for navigating an artwork bundle.
- **Alt: mark3labs/mcp-filesystem-server** (Go, single static binary, no Node) — zero-dependency deployment.

### 2.3 Shell / command-runner MCP — the workhorse

- **Desktop Commander** (wonderwhy-er) — https://github.com/wonderwhy-er/DesktopCommanderMCP — very popular, Docker MCP catalog, ~18 tools, MIT. Run terminal commands with **interactive/long-running process control**, configurable shell, in-memory code exec, CSV/JSON/PDF/DOCX handling. Lets the agent run `file`, `strings`, `binwalk`, `7z`, `exiftool`, `objdump`, `readelf`, `floss`, emulators directly. Persistent-process control matters for tools that hang or need stdin.
  - **Safety (matters here):** full shell = full machine. For legacy executables, run inside a **disposable VM/container, no network, no host mounts beyond the sample dir, no host credentials** (matches the plan's CVE-hygiene worker §2.2). Disable the in-memory-exec / office features if unused.
  - **Lighter audit-friendly alts:** `mcp-server-commands` or "Shell Command Runner" (exec-only, smaller surface).

### 2.4 Binwalk / format / archive MCP

There is **no single flagship binwalk MCP**. Best paths:
- **FuzzingLabs/mcp-security-hub** — https://github.com/FuzzingLabs/mcp-security-hub — ~585★, active, **meta-MCP bundling 38 servers** incl. a dedicated `binwalk-mcp` (firmware/signature scan + extraction), `radare2-mcp`, `yara-mcp`, `capa-mcp`, `ghidra-mcp` (wraps pyghidra-mcp), `ida-mcp`. Docker-ready, non-root, Trivy-scanned. **Most credible way to get binwalk + carving over MCP**, and it bundles most of §2.6 too. (Thin wrappers around the CLIs.)
- **Underlying binwalk** (ReFirmLabs, Rust v3.x) — magic-byte ID, entropy analysis, recursive extraction of embedded archives/filesystems. **Pragmatic recommendation:** for unpack/identify, just run `binwalk`/`file`/`7z`/`unar` via the shell MCP (§2.3) unless you specifically want the hub's structured-JSON outputs.

### 2.5 Retrieval / RAG MCP — KB across rounds

- **Official Memory server** — https://github.com/modelcontextprotocol/servers/tree/main/src/memory — knowledge-graph persistent memory (entities/relations). Best for **structured per-artwork facts** ("PLAY.exe imports qtmlclient.dll → needs QuickTime"). Lightweight, no embeddings.
- **Official Chroma MCP** — https://github.com/chroma-core/chroma-mcp — ~569★, official, active. Collection CRUD, **semantic vector search** + full-text + metadata filter. Best for **fuzzy recall over decompiled code/strings/notes** — and pairs naturally with pyghidra-mcp (which uses ChromaDB internally). **Use both** (Memory = relational notes, Chroma = semantic corpus).

### 2.6 Other RE-relevant servers & a turnkey shortcut

- **capa-mcp** (capability detection, ATT&CK/MBC — borrowed for *characterization*, not threat) and **yara-mcp** (rule classification) — both inside FuzzingLabs hub.
- **mrphrazer/agentic-malware-analysis** — https://github.com/mrphrazer/agentic-malware-analysis — ~265★ (Tim Blazytko). A **ready-made Docker RE environment** (Kali) wiring a headless MCP server (Binary Ninja preferred, **Ghidra/pyghidra fallback**) + 50+ CLI tools (strings, rabin2, objdump, readelf, strace/ltrace, gdb, qemu-user, upx, ropper) + YARA/capa/FLOSS, designed for agentic CLIs. **Strong turnkey starting point** for this exact use case — clone it and swap in pyghidra as the disassembler.

**MCP bottom line:** **pyghidra-mcp** (decompile core, headless, semantic search) + **radare2-mcp** (fast free second opinion) + official **filesystem** + **Desktop Commander** (sandboxed) + **binwalk via shell or FuzzingLabs hub** + **Memory + Chroma** (KB). Fastest bootstrap = fork `agentic-malware-analysis`.

---

## 3. Agentic framework — the analyst tool loop

> **Updated 2026-07-19.** The loop this section originally selected a framework *for* — bounded
> static↔think↔reflect rounds driven by `Agent.iter`/`.next()` — shipped, ran, and was then
> **superseded by the analyst**
> ([`design/agentic-investigation-design.md`](design/agentic-investigation-design.md)): a
> **single pydantic-ai `Agent`** with navigation / graph / extraction tools over the evidence
> workspace, unbounded by default — `UsageLimits(request_limit=…)` is only an optional
> **runaway backstop** (no token/cost
> budgets), run in a thin deterministic session loop (≤ 3 sessions, partial-report seeding via
> the `note_finding` accumulator). The framework verdict below **still stands** — PydanticAI
> carries the analyst — but the winning features shifted: tool-arg repair, `output_type`
> validation retries, `UsageLimits`, and the test doubles (`FunctionModel`/`TestModel`) matter;
> `Agent.iter` node-stepping does not (we no longer interleave rounds by hand).

### 3.1 The "pi framework" investigation — honest verdict

"pi" is **overloaded**; "pi framework" most plausibly does **not** mean PydanticAI:

1. **`earendil-works/pi`** (https://github.com/earendil-works/pi) — the prominent "pi": a **TypeScript/JS** minimal AI agent toolkit by Mario Zechner — shortest system prompt of any agent, four core tools (Read/Write/Edit/Bash), a unified multi-provider LLM API (`@earendil-works/pi-ai`, 20+ providers), extensions instead of built-in complexity. Foundational agent inside "OpenClaw"; written up by Armin Ronacher (https://lucumr.pocoo.org/2026/1/31/pi/). **This is almost certainly what "the pi framework" means colloquially in 2026 — but it's JS, wrong runtime for a LiteLLM/Python loop.** Its *philosophy* (tiny loop, write-your-own-tools, no opinionated orchestration) is exactly the spirit to copy.
2. **`pi-agent` on PyPI** (https://pypi.org/project/pi-agent/ · github.com/aniketmaurya/pi-py) — an **independent Python reimplementation** of pi's ideas. Provider-agnostic runtime, OpenAI Responses+Completions providers. **But alpha** (v0.1.0, Feb 2026, single-maintainer, no documented LiteLLM/MCP yet) — too immature to bet on; watch it.
3. **PydanticAI** — no evidence the community actually calls it "pi"; the "π/pi" nickname points to earendil-works/pi.

**Takeaway:** take pi's *philosophy* (own your loop, minimal deps) and apply it with a mature **Python** framework — which is the comparison below.

### 3.2 Framework comparison

Ratings ★(poor)–★★★★★(excellent), criteria: (1) LiteLLM/OpenAI-compat · (2) model tiering · (3) tools+MCP · (4) custom-loop control · (5) lightweight/low-upkeep · (6) Python-native/maturity.

| Framework | 1 | 2 | 3 | 4 | 5 | 6 | One-line take |
|---|---|---|---|---|---|---|---|
| **PydanticAI** ⭐ | ★★★★★ | ★★★★★ | ★★★★★ | ★★★★★ | ★★★★ | ★★★★★ | Native `LiteLLMProvider`+arbitrary `base_url`; **`Agent.iter`/`AgentRun.next()`** = genuine node-by-node loop control; native MCP client (servers = toolsets); validation-retry gives reflection free; ~16.5k★, Pydantic-company-backed. |
| **LangGraph** | ★★★★ | ★★★★ | ★★★★★ | ★★★★★ | ★★ | ★★★★★ | Most powerful explicit `StateGraph` (KB = state object, hard-stop edge) but drags LangChain weight/churn — against "lightweight, low-upkeep." |
| **OpenAI Agents SDK** | ★★★★ | ★★★★ | ★★★ | ★★★ | ★★★★ | ★★★★★ | Clean, but the **opinionated `Runner.run` loop** — a custom deterministic alternation means fighting/bypassing it. LiteLLM adapter is official-but-beta. |
| **smolagents** (HF) | ★★★★★ | ★★★★ | ★★★★ | ★★★★ | ★★★★★ | ★★★★★ | ~26k★, ~1k-LOC core, first-class `LiteLLMModel`, native `MCPClient`. **CodeAgent** paradigm (LLM writes Python) is great if static analysis = tool-callable Python, slightly off-axis for a strictly deterministic flow. |
| **DSPy** | ★★★★★ | ★★★★ | ★★★ | ★★★★ | ★★★★ | ★★★★ | `dspy.LM` = LiteLLM wrapper (best backend coverage). But its center is **prompt optimization/compilation**, not orchestration/MCP. Use if you want optimizable reflection prompts. |
| **CrewAI** | ★★★★ | ★★★ | ★★★ | ★★ | ★★★ | ★★★★ | Role/crew/task-opinionated; fights a hand-rolled deterministic loop. |
| **AutoGen / ag2** | ★★★★ | ★★★ | ★★★ | ★★ | ★★ | ★★★ | Conversation-centric multi-agent; heavyweight; fork-split governance uncertainty. |
| **Letta** (MemGPT) | ★★★★ | ★★★ | ★★★ | ★★ | ★★ | ★★★★ | Tiered-memory *runtime* — agents run inside Letta. Tempting for "accumulating KB" but it's a stateful platform you adopt, not a loop you control. Borrow the memory ideas, not the runtime. |
| **Atomic Agents** | ★★★★ | ★★★★ | ★★★★ | ★★★★★ | ★★★★★ | ★★★ | "Extremely lightweight," Instructor+Pydantic; schema-in/out "atoms" you wire with your own control flow; MCP examples exist. **Strong dark-horse** for lightweight + custom-control. Smaller community; LiteLLM via Instructor (proxy fits). |
| **PocketFlow** | ★★★★ | ★★★★★ | ★★★ | ★★★★★ | ★★★★★ | ★★★ | **~100-line core, zero deps**, Graph + Shared Store (Shared Store = your KB). Maximally aligned with the pi philosophy in Python — but **you build everything** (BYO LiteLLM call, BYO MCP wiring). |

(All BYO ratings for PocketFlow assume you call LiteLLM directly and wire MCP via LiteLLM's MCP gateway.)

### 3.3 Recommendation

**Primary: PydanticAI.** The only framework that hits **all six** criteria without compromise. Native `LiteLLMProvider` + arbitrary `base_url`; trivial 2-tier model swapping (instantiate a fast model + a think model, pick per step); **native MCP client** (servers = toolsets); and the decisive feature — **`Agent.iter` / `AgentRun.next()` + `pydantic_graph`** — gives genuine node-by-node control to interleave deterministic static rounds with LLM reflect rounds, while validation-retry gives reflection for free. The accumulating KB lives in graph state / agent deps. Heavier than PocketFlow but company-backed, type-safe, production-ready, low-churn — the right call for a maker who values low upkeep.

**Concrete shape (as shipped, 2026-07):** alias-addressed `OpenAIChatModel`s behind one OpenAI-compatible gateway (capability → tier routing in `ai/tiers.py`), and **one analyst `Agent`** (`ai/investigate/loop.py`) whose tools are the domain: `list_tree`/`grep_sources`/`read_slice` (read-only, path-jailed), the reused graph accessors (`entry_candidates`/`top_by_rank`/`get_node`/`neighbors`), `unpack`/`deep_read` (the existing deterministic extraction code, sequenced by the agent), and `note_finding` (the partial-results accumulator). `UsageLimits(request_limit=…)` is only an **optional runaway backstop** — `max_steps=None` (the default) passes `request_limit=None`, i.e. unlimited; the honest bound is the wall-clock deadline checked in every tool. The deterministic pipeline calls it in a thin session loop (≤ `max_sessions`, died/incomplete sessions reseeded with the partial report). No hand-rolled `Agent.iter` round choreography remains.

**Runner-up: PocketFlow** (with **Atomic Agents** as the close alternative). If you want to embody the **pi philosophy** — own every line, near-zero deps, Shared Store *is* the KB — PocketFlow's 100-line graph is the most honest lightweight choice (BYO LiteLLM + MCP). Pick **Atomic Agents** instead for the same lightweight/own-the-loop feel *with* structured Pydantic schemas + ready MCP examples (middle ground between PocketFlow's blank canvas and PydanticAI's full framework).

**Why not the popular ones:** LangGraph = most capable graphs but LangChain weight/churn; OpenAI Agents SDK / CrewAI / AutoGen impose opinionated loops you'd fight; Letta is a memory platform, not a library; DSPy solves a different problem (prompt optimization).

---

## 4. Recommended starting stack for artwork-autopsy

A single, concrete pick per slot — bias to **self-hostable open weights** for reproducible/offline runs, with API escalation where the reasoning is hardest. All exposed as **two LiteLLM aliases** so the backing model swaps in config, never code.

| Slot | Self-host default (open) | API escalation / fleet | Maps to |
|---|---|---|---|
| **`analysis/fast`** | **Qwen3-30B-A3B-Instruct-2507** (Q4, one 24GB GPU) [GWDG] | `gemini-2.5-flash-lite` or `deepseek-v4-flash` (cheapest) / `claude-haiku-4-5` | `CLASSIFY` (quick-pass orientation) · `NAVIGATE` · `INVESTIGATE` (the analyst tool loop — tool-calling-native tier) |
| **`analysis/think`** | **gpt-oss-120b** (one 80GB GPU) [GWDG] or **Qwen3-32B** (one 24GB) | **claude-opus-4-8** (adaptive thinking) / `GPT-5.4 Thinking` | `REFLECT` — understand-doc narration/synthesis |
| **vision** (sub-alias of think) | **Gemma 4 12B-it** (Apache OCR/UI) + **Molmo2-8B** (grounding) [GWDG] | **claude-opus-4-8** / `gemini-3.1-pro` | "does it render?", read UI text, identify assets |
| **code** (sub-alias) | **Qwen3-Coder-30B-A3B-Instruct** (one 24GB) [GWDG] | **claude-sonnet-4-6 → opus-4-8** | decompiled C, scripts, config, binary structure |
| **fine-tune** | *defer* — lookup table (Siegfried/PRONOM) + few-shot `analysis/fast` first; QLoRA a Gemma-3-1B/4B via Unsloth only after ~hundreds of labels | — | legacy file-type → runtime classifier (heavy; later) |

**MCP tool layer (the RE/IO hands):**
- **pyghidra-mcp** — headless decompile/xref/strings/semantic-search over legacy PE/ELF/Mach-O (the RE core).
- **radare2-mcp** — fast free second opinion.
- **official filesystem MCP** — walk the artwork bundle, read media as base64.
- **Desktop Commander** (in a sandboxed, network-less worker) — drive `file`/`binwalk`/`7z`/`exiftool`/`strings`/`floss`/emulators.
- **binwalk** via the shell MCP (or **FuzzingLabs/mcp-security-hub** for structured binwalk/capa/YARA in one Docker stack).
- **Memory MCP** (structured per-artwork facts) + **Chroma MCP** (semantic recall) = the accumulating KB across rounds.
- *Bootstrap shortcut:* fork **mrphrazer/agentic-malware-analysis** and swap in pyghidra.

**Framework:** **PydanticAI** — LiteLLM-native, tier swap trivial, native MCP client; it carries the shipped **analyst tool loop** (`ai/investigate/loop.py`: one agent, domain tools, an optional `UsageLimits` runaway backstop, tool-arg repair + `output_type` validation retries, `FunctionModel`/`TestModel` for stub-LLM tests — see the §3 note). Runner-up **PocketFlow** (or **Atomic Agents**) if you want to fully embody the "pi" own-every-line, near-zero-dep philosophy.

**Deploy-time re-verify:** live GWDG `/v1/models` list (rotates); exact Gemini-Pro-thinking ID; whether GLM-5.x weights are open vs GLM-4.6/4.7; pyghidra-mcp + Chroma MCP version pins.

---
