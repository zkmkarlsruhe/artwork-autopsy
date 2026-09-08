#!/bin/sh
# Vendor the shared vmctl-core schema into the image build context.
#
# docker/Dockerfile does `COPY vmctl-core /vmctl-core` (the 'drive' storage backend dep), but the
# Compose build context is this directory, and in the documented recursive checkout vmctl-core is a
# SIBLING (../vmctl-core) — outside the context. CI vendors it the same way (prepare:vmctl-core
# clones it to ./vmctl-core for kaniko); this is the local equivalent, so both layouts match.
#
# Run from the component root (or via `make up`). ./vmctl-core is gitignored.
set -eu

cd "$(dirname "$0")/.."
src=${VMCTL_CORE_PATH:-../vmctl-core}

if [ ! -f "$src/pyproject.toml" ]; then
    echo "vendor-core: no vmctl-core checkout at '$src'." >&2
    echo "  Clone the superproject recursively (git clone --recurse-submodules <url> vmctl)," >&2
    echo "  or point VMCTL_CORE_PATH at an existing checkout." >&2
    exit 1
fi

rm -rf vmctl-core
# -L: resolve a symlinked sibling, since Docker will not follow one out of the context anyway.
cp -RL "$src" vmctl-core
rm -rf vmctl-core/.git vmctl-core/.venv
echo "vendor-core: $src -> ./vmctl-core"
