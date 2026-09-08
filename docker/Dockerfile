# artwork-autopsy — SLIM worker image (charter "Container").
# Bakes: Siegfried (static binary, PRONOM signatures) + Magika + the Python app + lightweight CLIs
#        (siegfried/sf, exiftool, mediainfo, binwalk; ffprobe for media fallback).
# Does NOT bake: JVM / Ghidra / JHOVE / Tika — those run as docker-compose SIDE-CARS.
#
# NB: the HOST python is 3.12; this image PROVIDES 3.13 (the project pins ^3.13), so the worker
# runs the same interpreter the lockfile was resolved against regardless of the host.

# ---------------------------------------------------------------------------
# Stage 1 — fetch the Siegfried static binary + bake PRONOM signatures
# ---------------------------------------------------------------------------
FROM debian:13.6-slim AS siegfried
ARG SF_VERSION=1.11.1
ARG TARGETARCH=amd64
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl tar \
    && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL "https://github.com/richardlehane/siegfried/releases/download/v${SF_VERSION}/siegfried_${SF_VERSION}-1_${TARGETARCH}.deb" -o /tmp/sf.deb \
    && dpkg -i /tmp/sf.deb && rm /tmp/sf.deb \
    # Bake a fixed PRONOM signature set into the image for reproducible characterization.
    && sf -update

# ---------------------------------------------------------------------------
# Stage 2 — build the Python wheel/venv with Poetry (Python 3.13)
# ---------------------------------------------------------------------------
FROM python:3.14-slim AS builder
ENV POETRY_VERSION=2.4.1 \
    POETRY_VIRTUALENVS_IN_PROJECT=true \
    POETRY_NO_INTERACTION=1 \
    PIP_NO_CACHE_DIR=1
# build-essential: the vendored tree-sitter-lingo grammar is a C EXTENSION (src/parser.c +
# scanner.c, ~47k lines) with NO prebuilt wheel — it is compiled from source on every image build
# (poetry install builds the path dep below). python:3.14-slim ships the Python dev headers but no
# C compiler, so gcc/make are required here. Builder-stage only — the compiled .so carries to
# runtime inside the .venv COPY, so the runtime image needs no toolchain.
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir "poetry==${POETRY_VERSION}"
WORKDIR /app
# Dependency layer first (cache-friendly): only re-resolves when pyproject/lock change.
COPY pyproject.toml poetry.lock* README.md ./
COPY src ./src
# The vendored tree-sitter-lingo grammar (path dep in pyproject) — MUST be in the build context
# before `poetry install`, which compiles it into the .venv.
COPY vendor ./vendor
# The shared vmctl-core schema — the 'drive' storage backend (storage.backend='drive', the
# analysis->drive handoff to rvmc) needs it. It is a SIBLING checkout (../vmctl-core), i.e. outside
# this build context, so it has to be vendored to ./vmctl-core first: CI does that in
# prepare:vmctl-core, a local build does it with `./docker/vendor-core.sh` (or `make up`). Copying
# it to /vmctl-core also satisfies pyproject's ../vmctl-core path-dep (WORKDIR /app -> ../ is /).
COPY vmctl-core /vmctl-core
# Install runtime deps into the in-project .venv, then build + install the app wheel itself, then
# the vmctl-core schema from the vendored path. --no-deps: its deps (pydantic/pyyaml/jinja2/
# pydantic-settings) are already satisfied by the app's main deps. Carries to runtime via .venv COPY.
RUN poetry install --only main --no-root \
    && poetry build -f wheel \
    && /app/.venv/bin/pip install --no-deps dist/*.whl \
    && /app/.venv/bin/pip install --no-deps /vmctl-core

# ---------------------------------------------------------------------------
# Stage 3 — the slim runtime
# ---------------------------------------------------------------------------
FROM python:3.14-slim AS runtime
# Lightweight CLIs the charter keeps IN the worker (parse-only, no JVM):
#   libmagic1            — python-magic backend (Siegfried magic fallback)
#   libarchive-tools     — bsdtar (broad archive support for unpack)
#   p7zip-full           — 7z / rar-ish archives
#   mediainfo            — media_info tool (primary)
#   ffmpeg               — ffprobe (media_info fallback)
#   libimage-exiftool-perl — exif tool
#   binwalk              — firmware/embedded-blob carving (charter SLIM list)
#   binutils             — readelf/strings for binary_parse (parse-only, never ldd)
#   unar                 — The Unarchiver CLI: fork-preserving expand of Mac StuffIt/BinHex
#                          (.sit/.sitx/.hqx) so classic_mac works actually unpack (unpack.py)
#   graphviz             — the `dot` binary: lays out the report's run-graph + behavior-map into
#                          scalable SVG at report-build time (autopsy/svg_render.py) — no client
#                          mermaid. Absence degrades the report to DOT source, never fails a write.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libmagic1 \
        libarchive-tools \
        p7zip-full \
        mediainfo \
        ffmpeg \
        libimage-exiftool-perl \
        binwalk \
        binutils \
        unar \
        graphviz \
    && rm -rf /var/lib/apt/lists/*

# docker CLI (client only) — the Java/Director deep-read side-cars are driven via `docker exec`
# over the /var/run/docker.sock the worker mounts (see docker-compose). reason/java.py +
# reason/director.py gate ``available`` on ``shutil.which("docker")`` and shell out; without the
# binary those side-cars can never run in the shipped image. Only the CLI is needed (the daemon is
# the host's), so pull docker-ce-cli from Docker's apt repo — keeps the slim image lean (no engine).
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl gnupg \
    && install -m 0755 -d /etc/apt/keyrings \
    && curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc \
    && chmod a+r /etc/apt/keyrings/docker.asc \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $(. /etc/os-release && echo \"$VERSION_CODENAME\") stable" \
        > /etc/apt/sources.list.d/docker.list \
    && apt-get update && apt-get install -y --no-install-recommends docker-ce-cli \
    && rm -rf /var/lib/apt/lists/*

# Siegfried binary + its baked PRONOM signature home. The deb + `sf -update` install the active
# signature set under /usr/share/siegfried (default.sig is what `sf` loads — confirmed by
# `sf -version`). SIEGFRIED_HOME pins it so identification is reproducible regardless of $HOME.
COPY --from=siegfried /usr/bin/sf /usr/bin/sf
COPY --from=siegfried /usr/share/siegfried /usr/share/siegfried
ENV SIEGFRIED_HOME=/usr/share/siegfried

# The Python venv (app + deps, incl. Magika).
COPY --from=builder /app/.venv /app/.venv
ENV PATH="/app/.venv/bin:${PATH}" \
    PYTHONUNBUFFERED=1
WORKDIR /app
COPY src ./src
COPY pyproject.toml README.md ./
# The vendored Lingo grammar (Adobe/Macromedia Director) — tree-sitter-language-pack ships NO Lingo,
# so codesem.parse loads it from this wheel via the _LEGACY_WHEEL path. Built from src/parser.c here.
COPY vendor/tree-sitter-lingo ./vendor/tree-sitter-lingo

# Code-semantics probe: tree-sitter + ALL grammars via one pre-compiled pack (no build toolchain).
# tree-sitter-language-pack ships ~165 grammars (html/css/js/php/bash/python/perl/ruby/lua/actionscript/
# java/c/…) behind get_language(name), so codesem.parse teaches a new language with one LANG_BY_EXT
# line, not a new wheel. tree-sitter is the ONE engine (a HARD dep — there is no regex fallback tier;
# codesem degrades to nothing only if a grammar is somehow absent), so this install is load-bearing.
# Lingo is the ONE grammar the pack lacks: compile+install the vendored tree_sitter_lingo wheel from
# its generated C (needs gcc only for this step — installed then purged to keep the slim image lean).
RUN /app/.venv/bin/pip install --no-cache-dir \
        tree-sitter==0.26.0 \
        tree-sitter-language-pack==1.13.7 \
    && apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev \
    && /app/.venv/bin/pip install --no-cache-dir ./vendor/tree-sitter-lingo \
    && apt-get purge -y gcc libc6-dev && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/* \
    && /app/.venv/bin/python -c "import tree_sitter_lingo, tree_sitter; tree_sitter.Language(tree_sitter_lingo.language()); print('lingo grammar OK')"

# Quick build-time sanity: every SLIM binary the static tools shell out to is present.
RUN sf -version && exiftool -ver && mediainfo --Version >/dev/null 2>&1 \
    && command -v binwalk >/dev/null && command -v docker >/dev/null \
    && command -v unar >/dev/null && dot -V \
    && python -c "import magika; magika.Magika()" \
    && echo "slim toolchain OK"

# Default: run the arq worker. The api service overrides CMD (see docker-compose).
CMD ["arq", "autopsy.queue.WorkerSettings"]
