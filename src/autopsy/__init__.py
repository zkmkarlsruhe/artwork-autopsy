"""artwork-autopsy — intake/triage engine for born-digital artworks (see docs/DESIGN.md)."""

import os

__version__ = "0.1.0"


def code_version() -> str:
    """The deployed build (the image's AUTOPSY_VERSION: calver + commit), else the package version."""
    return os.environ.get("AUTOPSY_VERSION") or __version__
