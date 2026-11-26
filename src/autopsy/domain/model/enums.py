"""Back-compat shim: the shared vocabulary enums now live in the true leaf ``autopsy.domain.enums``.

They were moved OUT of the ``model`` package because importing ``autopsy.domain.model.enums`` runs
the ``model`` package ``__init__`` (which pulls ``model.report`` -> ``behavior_map``), so the enums
could never actually be imported "without triggering the model package" as their docstring intended —
that defeated the ``behavior_map`` cycle break and left the import order load-bearing. The real leaf
(``autopsy/domain/enums.py``, whose only parents are the empty ``autopsy`` / ``autopsy.domain``
inits) has no such side effect. This module re-exports for every existing importer.
"""

from __future__ import annotations

from autopsy.domain.enums import (
    _AUTHORITY_RANK as _AUTHORITY_RANK,
)
from autopsy.domain.enums import (
    AnswerStatus as AnswerStatus,
)
from autopsy.domain.enums import (
    Authority as Authority,
)
from autopsy.domain.enums import (
    Confidence as Confidence,
)
from autopsy.domain.enums import (
    CopyRole as CopyRole,
)
from autopsy.domain.enums import (
    JobStatus as JobStatus,
)
from autopsy.domain.enums import (
    Layer as Layer,
)
from autopsy.domain.enums import (
    authority_rank as authority_rank,
)
