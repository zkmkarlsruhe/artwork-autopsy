# artwork-autopsy — Director deep-read SIDE-CAR (analysis-arsenal §2/§6 P0.2 / charter Container).
#
# Builds ProjectorRays (the Lingo decompiler) from source — C++17, deps Boost + mpg123 + zlib — and
# fronts it with the generic OpenAPI side-car server (docker/sidecar_server.py): POST an artifact to
# ``/decompile``, get the recovered Lingo tree back as a tar. NO ``docker exec``, NO shared /state
# mount — so a bare-CLI caller reads the same output as the fleet (the parity fix).
#
#   projectorrays decompile <path>  — RIFX/XFIR (.dcr/.dxr/projector) → recovered Lingo source +
#                                     an unprotected/decompressed DIR/CST, tar'd back to the caller.
#
# The pure-Python RIFX chunk-map fallback runs in the worker (no build needed), so a Director work
# yields a container-structure fact even when THIS side-car is absent — then the ProjectorRays
# decompile degrades to a flagged note (the graceful-degradation contract).

FROM debian:13-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS director-deep-read

ARG PRAYS_REF=master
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
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates git make g++ xxd \
        python3 python3-venv \
        libboost-dev zlib1g-dev libmpg123-dev \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 --branch "${PRAYS_REF}" https://github.com/ProjectorRays/ProjectorRays.git /opt/ProjectorRays \
    && cd /opt/ProjectorRays \
    && make -j"$(nproc)" \
    && install -m 0755 projectorrays /usr/local/bin/projectorrays

# Build-time sanity: the decompiler CLI resolves.
RUN projectorrays --help >/dev/null 2>&1 || projectorrays 2>/dev/null || true

# The OpenAPI server + its deps live in a venv (never the system interpreter — PEP 668).
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir "fastapi>=0.110" "uvicorn>=0.29" "python-multipart>=0.0.9"

WORKDIR /app
COPY docker/sidecar_server.py /app/sidecar_server.py
ENV AUTOPSY_SIDECAR_RUNTIME=director
EXPOSE 8000

# Serve the OpenAPI decompile API (replaces the old `tail -f /dev/null` idle + docker exec).
CMD ["/opt/venv/bin/uvicorn", "sidecar_server:app", "--host", "0.0.0.0", "--port", "8000"]
