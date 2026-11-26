# artwork-autopsy — .NET deep-read SIDE-CAR (analysis-arsenal §6 / charter Container).
#
# ILSpy's `ilspycmd` (IL → C#) is a .NET global tool, so (like the Java + Director side-cars) it is
# kept OUT of the slim worker and runs here. The `DotNetDeepReader` adapter (reason/dotnet.py) shells
# INTO this container via `docker exec` over the shared `state` volume (the artwork drive), so the
# source path it hands ilspycmd (`analysis/dotnet/<artifact>/src/…`) resolves identically inside:
#
#   ilspycmd -o <srcdir> <assembly>  — managed PE (CLR/IL) → recovered C# source tree. The reader then
#                                      scans the emitted .cs for URLs + network/process APIs
#                                      (HttpClient/WebClient/Socket/Process.Start → dead-link Findings).
#
# CRITICAL: the reader runs ilspycmd as the HOST worker's uid:gid (NOT root) and ilspycmd WRITES the
# source tree onto the shared /state mount, so the tool lives in a world-readable shared path
# (/opt/ilspy) and DOTNET_CLI_HOME=/tmp + HOME=/tmp give the .NET host a writable home/first-run cache
# for an arbitrary uid.
#
# The pure-Python half (CLI header, CLR era, AssemblyRef/TargetFramework) runs in the worker with NO
# .NET, so a managed PE yields deterministic facts even when THIS side-car is ABSENT — then the
# ilspycmd decompile degrades to a flagged note (the graceful-degradation contract).

# SDK 10.0 (current LTS): the latest stable ilspycmd (10.1.x) targets .NET 10, so a 9.0 SDK fails the
# tool install ("DotnetToolSettings.xml not found"). Bump the base with the tool, don't pin it back.
FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:8c6edfb26c85153f236d26efebd9ad349aec403583f343f201ee67838b23658d AS dotnet-deep-read

# Writable home + first-run cache for an ARBITRARY (non-root) uid; silence the .NET first-run noise;
# roll a tool built for an older major forward onto this SDK's runtime if needed.
ENV DOTNET_CLI_HOME=/tmp \
    HOME=/tmp \
    DOTNET_NOLOGO=1 \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_ROLL_FORWARD=Major

# ILSpy's CLI installed to a SHARED tool path (world-readable), symlinked onto PATH.
RUN dotnet tool install --tool-path /opt/ilspy ilspycmd \
    && ln -s /opt/ilspy/ilspycmd /usr/local/bin/ilspycmd \
    && chmod -R a+rX /opt/ilspy

# Build-time sanity: the ilspycmd CLI resolves. Tolerant like the templates.
RUN ilspycmd --help >/dev/null 2>&1 || true

# OpenAPI server + deps in a venv (never the system interpreter — PEP 668).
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
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir "fastapi>=0.110" "uvicorn>=0.29" "python-multipart>=0.0.9"
WORKDIR /app
COPY docker/sidecar_server.py /app/sidecar_server.py
ENV AUTOPSY_SIDECAR_RUNTIME=dotnet
EXPOSE 8000
# Serve the OpenAPI decompile API (replaces docker exec + shared mount).
CMD ["/opt/venv/bin/uvicorn", "sidecar_server:app", "--host", "0.0.0.0", "--port", "8000"]
