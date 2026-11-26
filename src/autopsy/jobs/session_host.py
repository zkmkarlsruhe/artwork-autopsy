"""StoreSessionHost — the Postgres-backed :class:`~autopsy.domain.ports.SessionHost` (P3/H4/H5).

The store-driven entry path (runner child → ``execute_job``) speaks to the researcher through the job
store: the analyst posts questions and polls for answers, the researcher injects unsolicited guidance,
the network-scope decision is durable, preflight is persisted, and the terminal result is committed
early so a late SIGKILL keeps the done-partial. This class folds all of that — previously scattered
across ``cli._store_chat_callbacks``, ``_commit_early``, and ``execute_job``'s ``on_preflight`` lambda —
behind the ONE port the pipeline now takes.
"""

from __future__ import annotations

import contextlib
import time
from typing import TYPE_CHECKING, Any

from autopsy.domain.model import blank_text

if TYPE_CHECKING:
    from autopsy.domain.ports import Progress
    from autopsy.jobs import JobStore

#: HITL poll cadence + the ceiling on ONE blocking ask. The analyst has no caps, but a question can't
#: wait forever: the runner enforces a HARD job timeout as wall-clock from job start, and a killed child
#: composes NO partial. So the ceiling is deliberately SHORT (5 min — ample for a researcher watching the
#: live view) and well under that headroom; on fall-through the agent proceeds and flags an unknown.
_ASK_POLL_S = 2.0
_ASK_MAX_WAIT_S = 300
_ASK_BEAT_S = 20  # stamp the heartbeat while blocked so the wait itself doesn't look stale


class StoreSessionHost:
    """A :class:`~autopsy.domain.ports.SessionHost` backed by a :class:`~autopsy.jobs.JobStore`."""

    def __init__(
        self,
        store: JobStore,
        job_id: str,
        *,
        progress: Progress,
        reports_path: str,
        owner: str,
        attempt: int | None,
    ) -> None:
        self._store = store
        self._job_id = job_id
        self._progress = progress
        self._reports_path = reports_path
        self._owner = owner
        self._attempt = attempt

    @property
    def progress(self) -> Progress:
        return self._progress

    def interactive(self) -> bool:
        return True  # a researcher can answer via the web UI (store poll)

    def preflight_mode(self) -> str:
        return "async"  # persist + pause for out-of-band confirmation

    def cancelled(self) -> bool:
        # Cooperative cancel: the UI's POST /jobs/{id}/cancel sets the flag; the analyst polls it
        # between turns and composes a graceful partial — no signal needed for a UI-driven stop.
        # The claim identity makes a lost claim (requeued + re-claimed elsewhere) a cancel too.
        try:
            return self._store.is_cancel_requested(
                self._job_id, owner=self._owner, attempt=self._attempt
            )
        except Exception:
            return False

    def ask(self, question: str) -> str | None:
        """Post the analyst's question, then poll the store for the researcher's answer — off the event
        loop (the tool wraps this in ``to_thread``), honouring cancel and keeping the heartbeat alive so
        a thinking researcher doesn't trip the stale sweep.

        A question whose first paragraph (callers append context / ``(for: …)`` after a blank
        line) is empty or a spelled-out null is refused, not posted: an empty "None" in the chat
        asks the researcher nothing and blocks the run on their reply."""
        if blank_text(question.lstrip().partition("\n\n")[0]):
            with contextlib.suppress(Exception):
                self._store.emit_event(
                    self._job_id, "investigate", "refused an empty researcher question — not asked"
                )
            return None
        try:
            qid = self._store.post_message(self._job_id, "analyst", "question", question[:4000])
        except Exception:  # no channel → let the agent proceed and flag an unknown
            return None
        with contextlib.suppress(Exception):
            self._store.emit_event(
                self._job_id, "investigate", f"awaiting researcher: {question[:120]}"
            )
        deadline = time.monotonic() + _ASK_MAX_WAIT_S
        last_beat = time.monotonic()
        while time.monotonic() < deadline:
            with contextlib.suppress(Exception):
                if self._store.is_cancel_requested(
                    self._job_id, owner=self._owner, attempt=self._attempt
                ):
                    return None
                ans = self._store.answer_for(self._job_id, qid)
                if ans is not None:
                    self._store.emit_event(
                        self._job_id, "investigate", "researcher answered — resuming"
                    )
                    return ans
                # A free-form thought injected WHILE the analyst is blocked also answers the question —
                # the UI sends everything as guidance, so the researcher never has to distinguish
                # 'answer' from 'steer'; any message unblocks the wait.
                guided = self._store.drain_guidance(self._job_id)
                if guided:
                    self._store.emit_event(
                        self._job_id, "investigate", "researcher guided — resuming"
                    )
                    return " ".join(guided)
            now = time.monotonic()
            if now - last_beat >= _ASK_BEAT_S:
                with contextlib.suppress(Exception):
                    self._store.heartbeat(self._job_id, owner=self._owner, attempt=self._attempt)
                last_beat = now
            time.sleep(_ASK_POLL_S)
        with contextlib.suppress(Exception):
            self._store.emit_event(self._job_id, "investigate", "no researcher answer — proceeding")
        return None

    def drain_guidance(self) -> list[str]:
        try:
            return self._store.drain_guidance(self._job_id)
        except Exception:
            return []

    def recall_scope(self) -> str | None:
        try:
            return self._store.scope_decision(self._job_id)
        except Exception:
            return None

    def remember_scope(self, scope: str) -> None:
        with contextlib.suppress(Exception):
            self._store.record_scope_decision(self._job_id, scope)

    def confirm_installer(self, report: Any) -> bool:
        return False  # store path never confirms synchronously — it pauses (see preflight_mode)

    def on_preflight(self, report: Any) -> None:
        from autopsy.jobs.execute import write_preflight

        with contextlib.suppress(Exception):  # persistence must never fail the analysis
            write_preflight(self._reports_path, report)

    def on_terminal(self, summary: dict[str, Any]) -> None:
        """Commit a TERMINAL result once the deterministic record is on disk, BEFORE the slow LLM
        narration, so a SIGKILL during it keeps the done-partial (``fail_if_active`` won't touch a
        terminal row) along with a complete provisional record."""
        st = str(summary.get("status", ""))
        if st in ("done", "done-partial", "failed"):
            with contextlib.suppress(Exception):
                self._store.finish(
                    self._job_id, st, result=summary, owner=self._owner, attempt=self._attempt
                )

    def member_prevalence(self, work: str, keys: set[str]) -> dict[str, int]:
        try:
            return self._store.member_prevalence(work, keys)
        except Exception:  # the index is a signal, never a reason to fail the analysis
            return {}

    def record_members(self, work: str, rows: list[tuple[str, str]]) -> None:
        with contextlib.suppress(Exception):
            self._store.record_members(work, rows)
