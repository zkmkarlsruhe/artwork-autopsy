# artwork-autopsy — Flash deep-read SIDE-CAR (analysis-arsenal §6 / charter Container).
#
# JPEXS FFDec is a JVM tool, so (like the Java + Director side-cars) it is kept OUT of the slim worker
# and runs here in its own image. The `FlashDeepReader` adapter (reason/flash.py) shells INTO this
# container via `docker exec` over the shared `state` volume (the artwork drive), so the export path it
# hands FFDec (`analysis/flash/<artifact>/export/…`) resolves identically inside the container:
#
#   ffdec -export script <outdir> <target>  — SWF tag stream → recovered AS2/AS3 source. The reader
#                                             then scans the emitted .as for navigateToURL/loadMovie/
#                                             getURL/URLLoader endpoints (→ dead-link Findings).
#
# CRITICAL: the reader runs FFDec as the HOST worker's uid:gid (NOT root) and FFDec WRITES the export
# tree onto the shared /state mount, so the tool must live in a world-readable/executable location and
# have a WRITABLE config dir for an arbitrary uid — HOME=/tmp gives JPEXS a writable ~/.config/JPEXS.
#
# The pure-Python SWF header + tag-stream pass runs in the worker with NO JVM, so a Flash work yields a
# structural fact even when THIS side-car is ABSENT — then the FFDec decompile degrades to a flagged
# note (the graceful-degradation contract).

FROM eclipse-temurin:26-jre@sha256:0dbf52b3861a84e2a19c503245504e5a71a5f071ccb9c48997efd4a3454a52b7 AS flash-deep-read

# Pinned JPEXS FFDec release. Bump deliberately; verify on the box.
ARG FFDEC_VERSION=26.2.1

# JPEXS writes its config/cache under $HOME — point it at a world-writable path so an arbitrary
# (non-root) uid can run the exporter without a writable home of its own.
ENV HOME=/tmp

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
    # --- JPEXS FFDec (cross-platform zip: ffdec.sh + ffdec.jar + lib/) → /opt/ffdec ---
    && curl -fsSL "https://github.com/jindrapetrik/jpexs-decompiler/releases/download/version${FFDEC_VERSION}/ffdec_${FFDEC_VERSION}.zip" -o /tmp/ffdec.zip \
    && mkdir -p /opt/ffdec \
    && unzip -q /tmp/ffdec.zip -d /opt/ffdec \
    && rm /tmp/ffdec.zip \
    && chmod 0755 /opt/ffdec/ffdec.sh \
    # World-executable wrapper on PATH — headless CLI. ffdec.sh runs `java -jar ffdec.jar "$@"`.
    && printf '#!/bin/sh\nexec /opt/ffdec/ffdec.sh "$@"\n' > /usr/local/bin/ffdec \
    && chmod 0755 /usr/local/bin/ffdec \
    && apt-get purge -y unzip && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

# FFDec's AWT never needs a display for the command-line exporter — force headless for every JVM here.
ENV JAVA_TOOL_OPTIONS=-Djava.awt.headless=true

# Build-time sanity: the FFDec CLI resolves (prints command-line help). Tolerant like the templates.
RUN ffdec -help >/dev/null 2>&1 || ffdec --help >/dev/null 2>&1 || true

# OpenAPI server + deps in a venv (never the system interpreter — PEP 668).
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir "fastapi>=0.110" "uvicorn>=0.29" "python-multipart>=0.0.9"
WORKDIR /app
COPY docker/sidecar_server.py /app/sidecar_server.py
ENV AUTOPSY_SIDECAR_RUNTIME=flash
EXPOSE 8000
# Serve the OpenAPI decompile API (replaces docker exec + shared mount).
CMD ["/opt/venv/bin/uvicorn", "sidecar_server:app", "--host", "0.0.0.0", "--port", "8000"]
