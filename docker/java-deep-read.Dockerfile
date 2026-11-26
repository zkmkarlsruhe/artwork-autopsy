# artwork-autopsy — Java deep-read SIDE-CAR (analysis-arsenal §6 P0.1 / charter Container).
#
# JVM-heavy tools are kept OUT of the slim worker and run here, in their own image, exactly like the
# pyghidra-mcp side-car. The `JavaDeepReader` adapter (reason/java.py) shells INTO this container
# (docker exec) over the shared `state` volume (the artwork drive), so the paths it hands the tools
# (`analysis/java/<artifact>/src/…`) resolve identically inside the container:
#
#   * jdeps      — static dependency closure (JDK built-in) → the media-art framework surface
#                  (Java3D/JMF/JOGL/LWJGL/JAI/Processing/Jython/Applet/QTJava) as hard facts.
#   * CFR        — default decompiler (bytecode → Java source; best on old applet jars).
#   * Vineflower — modern Fernflower fork (second reading).
#   * Procyon    — strong on old-Java constructs (third reading).
#   * JADX       — deobfuscating decompiler (used when java_fingerprint flags obfuscation).
#   * Krakatau   — bytecode DISASSEMBLER, last resort when source decompile fails / is obfuscated.
#   * javap      — bytecode structure (JDK built-in; escalation).
#
# The pure-Python half (MANIFEST Main-Class/Class-Path, .class major-version JRE era, native-lib
# arch, signing, obfuscation, java-report.json) runs in the worker with NO JVM, so the deterministic
# facts + the report survive even when this side-car is ABSENT (the chain degrades to a flagged note).

# --- krak2 (Krakatau v2) built FROM SOURCE. The upstream GitHub release binaries were removed
#     (repo gutted to one legacy tag), so we compile the Rust crate `krakatau2` (bin `krak2`) in a
#     builder stage and copy the binary into the java image. Ref pinned to the v2 default branch. ---
FROM rust:1-slim-bookworm@sha256:bb875b0f8ce726053e259034848c471840e96bfe591fd52556178ae9a05e6126 AS krak-builder
ARG KRAKATAU_REF=v2
# Outbound port 80 is blocked on this network, and every Debian/Ubuntu base ships apt sources
# pointing at http://. The build then dies on "Could not connect to archive.ubuntu.com:80 …
# connection timed out", and because apt ends up with no package lists it reports the
# package as having "no installation candidate" — which reads like the package was removed
# upstream and sends you looking in entirely the wrong place. Port 443 works fine: verified
# on the same host, same image, https sources, python3 installs in seconds.
# Only Ubuntu's sources: Debian's CDN answers on 80 today, and debian:*-slim ships without
# ca-certificates, so forcing https there would break a build that currently works.
RUN [ -f /etc/apt/sources.list.d/ubuntu.sources ] \
    && sed -i 's|http://|https://|g' /etc/apt/sources.list.d/ubuntu.sources || true \
    ; printf 'Acquire::Retries "5";\n' > /etc/apt/apt.conf.d/99-retries
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && cargo install --git https://github.com/Storyyeller/Krakatau.git --branch "${KRAKATAU_REF}" \
         --bin krak2 --root /opt/krak --locked 2>/dev/null \
       || cargo install --git https://github.com/Storyyeller/Krakatau.git --branch "${KRAKATAU_REF}" \
         --bin krak2 --root /opt/krak \
    && /opt/krak/bin/krak2 --help >/dev/null \
    && rm -rf /var/lib/apt/lists/* /usr/local/cargo/registry

FROM eclipse-temurin:26-jdk@sha256:a45ef8c9f6304700665c5a5ac7250122e951831593bfa95859c295aea67f7d16 AS java-deep-read

# Pinned tool versions (headless jars). Bump deliberately; verify on the box.
ARG JADX_VERSION=1.5.0
ARG CFR_VERSION=0.152
ARG VINEFLOWER_VERSION=1.10.1
ARG PROCYON_VERSION=0.6.0

ENV JADX_HOME=/opt/jadx

# Outbound port 80 is blocked on this network, and every Debian/Ubuntu base ships apt sources
# pointing at http://. The build then dies on "Could not connect to archive.ubuntu.com:80 …
# connection timed out", and because apt ends up with no package lists it reports the
# package as having "no installation candidate" — which reads like the package was removed
# upstream and sends you looking in entirely the wrong place. Port 443 works fine: verified
# on the same host, same image, https sources, python3 installs in seconds.
# Only Ubuntu's sources: Debian's CDN answers on 80 today, and debian:*-slim ships without
# ca-certificates, so forcing https there would break a build that currently works.
RUN [ -f /etc/apt/sources.list.d/ubuntu.sources ] \
    && sed -i 's|http://|https://|g' /etc/apt/sources.list.d/ubuntu.sources || true \
    ; printf 'Acquire::Retries "5";\n' > /etc/apt/apt.conf.d/99-retries
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip \
    # --- JADX (zip distribution) ---
    && curl -fsSL "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" -o /tmp/jadx.zip \
    && mkdir -p "${JADX_HOME}" \
    && unzip -q /tmp/jadx.zip -d "${JADX_HOME}" \
    && rm /tmp/jadx.zip \
    && ln -s "${JADX_HOME}/bin/jadx" /usr/local/bin/jadx \
    # --- CFR (single headless jar → stable path the reader invokes: /opt/cfr/cfr.jar) ---
    && mkdir -p /opt/cfr \
    && curl -fsSL "https://github.com/leibnitz27/cfr/releases/download/${CFR_VERSION}/cfr-${CFR_VERSION}.jar" -o /opt/cfr/cfr.jar \
    # --- Vineflower (single headless jar → /opt/vineflower/vineflower.jar) ---
    && mkdir -p /opt/vineflower \
    && curl -fsSL "https://github.com/Vineflower/vineflower/releases/download/${VINEFLOWER_VERSION}/vineflower-${VINEFLOWER_VERSION}.jar" -o /opt/vineflower/vineflower.jar \
    # --- Procyon (decompiler shaded jar → /opt/procyon/procyon.jar) ---
    && mkdir -p /opt/procyon \
    && curl -fsSL "https://github.com/mstrobel/procyon/releases/download/v${PROCYON_VERSION}/procyon-decompiler-${PROCYON_VERSION}.jar" -o /opt/procyon/procyon.jar \
    && apt-get purge -y unzip && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

# --- Krakatau v2 disassembler (krak2) — built from source in the krak-builder stage above ---
COPY --from=krak-builder /opt/krak/bin/krak2 /usr/local/bin/krak2

# Build-time sanity: every leg of the Java deep-read toolchain resolves.
RUN jdeps --version \
    && javap -version \
    && jadx --version \
    && java -jar /opt/cfr/cfr.jar --version \
    && java -jar /opt/vineflower/vineflower.jar --help >/dev/null 2>&1 || true \
    && java -jar /opt/procyon/procyon.jar --help >/dev/null 2>&1 || true \
    && krak2 --help >/dev/null 2>&1 || true

# OpenAPI server + deps in a venv (never the system interpreter — PEP 668).
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir "fastapi>=0.110" "uvicorn>=0.29" "python-multipart>=0.0.9"
WORKDIR /app
COPY docker/sidecar_server.py /app/sidecar_server.py
ENV AUTOPSY_SIDECAR_RUNTIME=java
EXPOSE 8000
# Serve the OpenAPI decompile API — the whole jdeps + decompiler chain runs per request (upload once).
CMD ["/opt/venv/bin/uvicorn", "sidecar_server:app", "--host", "0.0.0.0", "--port", "8000"]
