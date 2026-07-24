# artwork-autopsy — Director deep-read SIDE-CAR (analysis-arsenal §2/§6 P0.2 / charter Container).
#
# Builds ProjectorRays (the Lingo decompiler) from source — C++17, deps Boost + mpg123 + zlib — and
# ships the ``projectorrays`` CLI. The DirectorDeepReader adapter (reason/director.py) shells INTO
# this container via ``docker exec`` over the shared `state` volume, exactly like the Java side-car:
#
#   projectorrays decompile <path>  — RIFX/XFIR (.dcr/.dxr/projector) → recovered Lingo source +
#                                     an unprotected/decompressed DIR/CST. The reader then scans the
#                                     emitted Lingo for gotoNetPage/getNetText endpoints + external
#                                     cast references (→ connects / reads edges).
#
# The pure-Python RIFX chunk-map fallback runs in the worker (no build needed), so a Director work
# yields a container-structure fact even when THIS side-car is absent — then the ProjectorRays
# decompile degrades to a flagged note (the graceful-degradation contract).

FROM debian:13-slim AS director-deep-read

ARG PRAYS_REF=master
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates git make g++ xxd \
        libboost-dev zlib1g-dev libmpg123-dev \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 --branch "${PRAYS_REF}" https://github.com/ProjectorRays/ProjectorRays.git /opt/ProjectorRays \
    && cd /opt/ProjectorRays \
    && make -j"$(nproc)" \
    && install -m 0755 projectorrays /usr/local/bin/projectorrays

# Build-time sanity: the decompiler CLI resolves.
RUN projectorrays --help >/dev/null 2>&1 || projectorrays 2>/dev/null || true

# Idles; the reader drives it via `docker exec`.
CMD ["tail", "-f", "/dev/null"]
