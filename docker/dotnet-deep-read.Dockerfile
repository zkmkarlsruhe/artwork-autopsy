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
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS dotnet-deep-read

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
