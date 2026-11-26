# artwork-autopsy — Unity deep-read SIDE-CAR (analysis-arsenal §6 / charter Container).  BEST-EFFORT.
#
# AssetRipper exports a Unity bundle's assets/scripts. Like the Java + Director side-cars it is kept
# OUT of the slim worker and runs here; the `UnityDeepReader` adapter (reason/unity.py) shells INTO
# this container via `docker exec` over the shared `state` volume, so the export path it hands the tool
# (`analysis/unity/<artifact>/export/…`) resolves identically inside:
#
#   AssetRipper <root> -o <outdir>   — the adapter's argv (positional bundle root + `-o` output dir).
#
# The pure-Python half (data-layout discovery, Unity version, Mono-vs-IL2CPP backend, platform, and the
# Assembly-CSharp.dll pointer that re-routes managed code to the .NET reader) runs in the worker with
# NO tool, so a Unity work yields deterministic facts even when THIS side-car is ABSENT — then the
# AssetRipper export degrades to a flagged note (the graceful-degradation contract).
#
# ┌─ CAVEAT (see the side-car's report) ─────────────────────────────────────────────────────────────┐
# │ The CURRENT official AssetRipper release (`AssetRipper_linux_x64.zip`, 1.3.x) ships ONE binary —  │
# │ `AssetRipper.GUI.Free` — a Native-AOT, InvariantGlobalization *headless web-server GUI*. Its ONLY │
# │ command-line arguments are --port / --headless / --log / --log-path / --local-web-file: there is  │
# │ NO positional-path + `-o <outdir>` batch-export CLI in the mainline build anymore (that was the   │
# │ old, retired `AssetRipperConsole`). So the adapter's `AssetRipper <root> -o <outdir>` argv is NOT │
# │ understood by this image's binary — the export half will NOT run (the reader's check=False +      │
# │ empty-tree read degrades it to an "empty"/flagged note, never a crash). Wiring up a real export   │
# │ needs either a wrapper that drives the headless web API, or a community batch CLI build. The image │
# │ still builds, starts and idles correctly; it is provisioned so the wiring is a drop-in later.     │
# └──────────────────────────────────────────────────────────────────────────────────────────────────┘
#
# The 1.3.x binary is Native AOT (self-contained, no .NET runtime needed) with InvariantGlobalization
# (no ICU) — runtime-deps carries just the native prerequisites (glibc/libstdc++/zlib/openssl). The tag
# tracks the .NET LTS major (10.0) purely for a maintained base: nothing here runs on the .NET runtime,
# but a base whose security updates have stopped is still a base whose security updates have stopped.

FROM mcr.microsoft.com/dotnet/runtime-deps:10.0@sha256:e6702e45635272155c2aa35568bcbdb975595c0afa73e2656a973d0a87703282 AS unity-deep-read

# Pinned AssetRipper release. Bump deliberately; verify on the box.
ARG ASSETRIPPER_VERSION=1.3.14

# AssetRipper writes user data under $HOME — point it at a world-writable path so an arbitrary
# (non-root) uid can run it without a writable home of its own.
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
    # --- AssetRipper (linux-x64 Native-AOT build) → /opt/assetripper ---
    && curl -fsSL "https://github.com/AssetRipper/AssetRipper/releases/download/${ASSETRIPPER_VERSION}/AssetRipper_linux_x64.zip" -o /tmp/assetripper.zip \
    && mkdir -p /opt/assetripper \
    && unzip -q /tmp/assetripper.zip -d /opt/assetripper \
    && rm /tmp/assetripper.zip \
    # Locate the AssetRipper executable inside the zip (single ~138 MB Native-AOT ELF named
    # `AssetRipper.GUI.Free`, with a sibling libcapstone.so it dlopens from its own dir). Make it
    # world-executable and symlink it onto PATH as `AssetRipper` (the exact name the adapter shells in
    # with). readlink(/proc/self/exe) resolves the symlink so AppContext.BaseDirectory stays
    # /opt/assetripper and the sibling native lib still resolves.
    && AR_BIN="$(find /opt/assetripper -maxdepth 3 -type f -iname 'AssetRipper*Free' | head -n1)" \
    && test -n "${AR_BIN}" \
    && chmod 0755 "${AR_BIN}" \
    && ln -s "${AR_BIN}" /usr/local/bin/AssetRipper \
    && chmod -R a+rX /opt/assetripper \
    && apt-get purge -y unzip && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

# Build-time sanity: the AssetRipper binary launches. VERY tolerant — the current GUI.Free binary
# treats an unknown flag by starting its web server, so cap it with `timeout` and never fail the build.
RUN timeout 20 AssetRipper --help >/dev/null 2>&1 || true

# OpenAPI server + deps in a venv (never the system interpreter — PEP 668).
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir "fastapi>=0.110" "uvicorn>=0.29" "python-multipart>=0.0.9"
WORKDIR /app
COPY docker/sidecar_server.py /app/sidecar_server.py
ENV AUTOPSY_SIDECAR_RUNTIME=unity
EXPOSE 8000
# Serve the OpenAPI decompile API — the client uploads the bundle root as a tar; the server expands
# it and runs AssetRipper over the tree (replaces docker exec + shared mount).
CMD ["/opt/venv/bin/uvicorn", "sidecar_server:app", "--host", "0.0.0.0", "--port", "8000"]
