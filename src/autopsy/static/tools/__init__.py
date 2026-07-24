"""Static-tool package — AUTO-IMPORTS every module here so tools self-register.

This is the mechanism that makes a new static tool a ZERO-shared-file-edit change: importing
``autopsy.static.tools`` walks this directory and imports every ``*.py`` module, each of which
runs its ``@register_tool`` decorator at import time and populates ``autopsy.static.registry``.

A fan-out agent therefore adds an analyzer by dropping ONE new file in this directory. Nothing
here changes; no list is maintained.
"""

from __future__ import annotations

import importlib
import pkgutil

# Import every sibling module so its @register_tool side-effects run.
for _module in pkgutil.iter_modules(__path__):
    if _module.name.startswith("_"):
        continue
    importlib.import_module(f"{__name__}.{_module.name}")

del importlib, pkgutil
