"""Standalone CLI entry (charter module layout): run the engine without the API/queue.

P1 supports ``autopsy analyze <archive>`` — runs the deterministic static pipeline locally with
the no-op ``StubReasoner`` and prints the KB manifest. The chassis that fan-out (P2/P3) extends
with enrichment + the AI loop. Uses the same domain ``run_pipeline`` the worker uses.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import logging
import shutil
import signal
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

from autopsy.artifacts import write_artifacts
from autopsy.config import get_settings
from autopsy.domain.kb import build_kb
from autopsy.domain.model import (
    Finding,
    IntakeReport,
    Job,
    JobContext,
    JobStatus,
    KBDoc,
    SourceInfo,
)
from autopsy.domain.pipeline import run_pipeline
from autopsy.domain.preflight import PreflightReport
from autopsy.domain.runbook import build_runbook, build_suggestions
from autopsy.reason.pydanticai import PydanticAIReasoner, StubReasoner
from autopsy.reason.routing import build_routing_deep_reader_from_settings
from autopsy.reason.understand import (
    LLMUnderstander,
    StubUnderstander,
    render_understand_md,
)
from autopsy.runtime.dispatch import dispatch as _catalog_dispatch
from autopsy.storage import build_storage

if TYPE_CHECKING:  # the concrete store is imported lazily inside _run_job (child-only dependency)
    from autopsy.jobs.store import JobStore


def _dispatch_runtimes(
    members: list[tuple[str, str]], kb: IntakeReport, *, declared: str | None
) -> list[Finding]:
    """Adapter: the yaml-catalog dispatcher as the pipeline's ``RuntimeDispatcher`` callable.

    Keeps the yaml import OUT of ``domain/`` (the loader lives in ``autopsy.runtime``); the pipeline
    only sees a thin callable returning finished Findings.
    """
    return _catalog_dispatch(members, kb, declared=declared).findings


_HINT_FIELDS = {
    "host_os",
    "runtime",
    "year",
    "artist",
    "title",
    "network_notes",
    "intended_behaviour",
}


def _build_context(text: str | None, hints: list[str] | None) -> JobContext:
    """Build a HUMAN-authority ``JobContext`` from ``--context`` free text + ``--hint key=value``.

    Unknown hint keys are ignored with a stderr warning; ``peripherals`` accepts a comma-list.
    """
    data: dict[str, object] = {}
    for raw in hints or []:
        if "=" not in raw:
            print(
                f"warning: ignoring malformed --hint {raw!r} (expected key=value)", file=sys.stderr
            )
            continue
        key, _, value = raw.partition("=")
        key = key.strip()
        value = value.strip()
        if key == "peripherals":
            data["peripherals"] = [p.strip() for p in value.split(",") if p.strip()]
        elif key in _HINT_FIELDS:
            data[key] = value
        else:
            print(f"warning: ignoring unknown --hint key {key!r}", file=sys.stderr)
    if text:
        data["text"] = text
    return JobContext.model_validate(data)


class _StderrProgress:
    """CLI churn view: print analyst progress to stderr so the researcher sees it working (the
    analysis runs with NO caps — see agentic-investigation-design.md). Throttled so a fast tool
    loop does not flood the terminal; stdout stays the clean scriptable surface."""

    def __init__(self) -> None:
        self._last = 0.0

    def emit(
        self, phase: str, message: str, *, done: int | None = None, total: int | None = None
    ) -> None:
        now = time.monotonic()
        if now - self._last < 0.5:  # ~2 Hz
            return
        self._last = now
        tail = f" [{done}/{total}]" if total else ""
        print(f"  · {phase}: {message}{tail}", file=sys.stderr, flush=True)


async def _analyze(
    archive: Path,
    *,
    no_llm: bool = False,
    context: str | None = None,
    hints: list[str] | None = None,
    assume_yes: bool = False,
) -> int:
    settings = get_settings()
    storage = build_storage(settings)
    job_id = f"job-cli-{archive.stem}"
    # Stage the archive into the job workspace so the static tools find it. Start from a CLEAN
    # workspace so a prior run's extracted tree never contaminates the cross-reference scan.
    ws = Path(storage.workspace_path(job_id))
    for stale in ws.glob(f"{archive.name}.unpacked"):
        shutil.rmtree(stale, ignore_errors=True)
    (ws / archive.name).write_bytes(archive.read_bytes())
    job = Job(
        job_id=job_id,
        source=SourceInfo(key="local", filename=archive.name),
        workspace=str(ws),
        status=JobStatus.QUEUED,
        context=_build_context(context, hints),
    )
    key = settings.llm.api_key
    use_llm = not no_llm and key and key != "sk-nokey"
    reasoner = PydanticAIReasoner(settings) if use_llm else StubReasoner()
    deep_reader = build_routing_deep_reader_from_settings(settings)
    # No caps on the analysis (agentic-investigation-design.md): it runs until coherent or the
    # researcher cancels. Ctrl-C / SIGTERM sets the cooperative cancel → the analyst composes a
    # PARTIAL report from what it found so far (never a lost run). A stderr heartbeat shows churn.
    cancelled = asyncio.Event()
    loop = asyncio.get_running_loop()
    for _sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):  # add_signal_handler is POSIX-only
            loop.add_signal_handler(
                _sig,
                lambda: (
                    print("\ncancelling — composing partial report…", file=sys.stderr, flush=True),
                    cancelled.set(),
                ),
            )

    # STEP 1.5 preflight: if the upload looks like it bundles a runtime installer, report + ask.
    # --yes auto-confirms; a TTY prompts; non-interactive without --yes stops (exit 3) with the note.
    def _confirm_installer(pf: PreflightReport) -> bool:
        print("\n" + "=" * 72 + f"\nPREFLIGHT — {archive.name}\n" + "=" * 72, file=sys.stderr)
        print(pf.message, file=sys.stderr)
        if assume_yes:
            print("\n[--yes] proceeding.", file=sys.stderr)
            return True
        if not sys.stdin.isatty():
            print(
                "\nNot a TTY — re-run with --yes to proceed, or upload the artwork's own files.",
                file=sys.stderr,
            )
            return False
        return input("\nProceed with the analysis anyway? [y/N] ").strip().lower() in ("y", "yes")

    # Human-in-the-loop chat (interactive CLI): a TTY researcher can answer the analyst's questions
    # inline. No answer on a non-TTY (piped/CI) → the agent proceeds and flags an unknown. Unsolicited
    # guidance has no channel in a blocking CLI (that's the web's job) — left off here.
    def _cli_ask(question: str) -> str | None:
        if not sys.stdin.isatty():
            return None
        print("\n" + "-" * 72 + "\nANALYST ASKS:\n" + question + "\n" + "-" * 72, file=sys.stderr)
        try:
            answer = input("your answer (blank to skip): ").strip()
        except EOFError:
            return None
        return answer or None

    kb = await run_pipeline(
        job,
        reasoner=reasoner,
        storage=storage,
        deep_reader=deep_reader,
        dispatcher=_dispatch_runtimes,
        member_cap=settings.budgets.max_static1_members,
        node_budget=settings.budgets.max_graph_nodes,
        max_sessions=settings.investigate.max_sessions,
        # Circle-check interval (never a cap): the run goes until solved/converged; every interval it
        # asks via _cli_ask whether to keep going. The researcher can also cancel at any time.
        ask_interval_s=settings.budgets.ask_interval_s,
        progress=_StderrProgress(),
        cancel=cancelled.is_set,
        ask=_cli_ask,
        confirm_installer=_confirm_installer,
    )
    if "preflight: analysis not run" in (kb.verdict or ""):
        print(kb.verdict, file=sys.stderr)
        return 3
    bundle = build_kb(kb)
    runbook = build_runbook(kb)
    suggestions = build_suggestions(kb)
    # Understand doc: narrate over the behavior map (LLM-assisted when enabled, template otherwise).
    # The kb/70-understand.md twin rides in the bundle; analysis/understand.md is written below.
    understander = LLMUnderstander(settings) if use_llm else StubUnderstander()
    understand_doc = await understander.narrate(kb)
    understand_md = render_understand_md(understand_doc)
    bundle.docs.append(KBDoc(name="70-understand.md", title="Understand", body=understand_md))
    # Persist the deliverables (jobs/<id>/analysis/ locally, analysis/ on a drive)
    # AND print them — stdout stays the scriptable surface.
    write_artifacts(
        storage.reports_path(job_id), bundle, runbook, suggestions, understand_md=understand_md
    )
    # Typed stage-1 handoff on an artwork drive (duck-typed — no vmctl_core import on local runs).
    finalize = getattr(storage, "finalize_analysis", None)
    if finalize is not None:
        finalize(job_id, status=kb.status.value, base_suggestion=suggestions.suggested_base_vm.pick)
    out = {
        "manifest": bundle.manifest.model_dump(mode="json"),
        "runbook": runbook.model_dump(mode="json"),
        "suggestions": suggestions.model_dump(mode="json"),
        "reports_path": storage.reports_path(job_id),
    }
    print(json.dumps(out, indent=2))
    return 0


#: Human-in-the-loop chat poll cadence + ceiling on ONE blocking ask. The analyst has no caps, but a
#: question can't wait forever: the runner enforces a HARD job timeout (wall_clock + side-car
#: headroom) as wall-clock from job start, and a killed child composes NO partial. So the ceiling is
#: deliberately SHORT (5 min — ample for a researcher who is watching the live view) and well under
#: that headroom, so a single slow ask can't tip a nearly-budget-spent run over the timeout; on
#: fall-through the agent proceeds and flags an unknown. Cancel short-circuits the wait immediately.
_ASK_POLL_S = 2.0
_ASK_MAX_WAIT_S = 300
_ASK_BEAT_S = 20  # stamp the heartbeat while blocked so the wait itself doesn't look stale


def _store_chat_callbacks(
    store: JobStore, job_id: str
) -> tuple[Callable[[str], str | None], Callable[[], list[str]]]:
    """Build the store-backed ``ask``/``guidance`` chat callbacks for the child (job/web path).

    ``ask`` posts the analyst's question, then polls the store for the researcher's answer — off the
    event loop (the tool wraps it in ``to_thread``), honouring cancel and keeping the heartbeat
    alive so a thinking researcher doesn't trip the stale sweep. ``guidance`` drains the
    researcher's unsolicited notes (delivered once).
    """

    def ask(question: str) -> str | None:
        try:
            qid = store.post_message(job_id, "analyst", "question", question[:4000])
        except Exception:  # no channel → let the agent proceed and flag an unknown
            return None
        with contextlib.suppress(Exception):
            store.emit_event(job_id, "investigate", f"awaiting researcher: {question[:120]}")
        deadline = time.monotonic() + _ASK_MAX_WAIT_S
        last_beat = time.monotonic()
        while time.monotonic() < deadline:
            with contextlib.suppress(Exception):
                if store.is_cancel_requested(job_id):
                    return None
                ans = store.answer_for(job_id, qid)
                if ans is not None:
                    store.emit_event(job_id, "investigate", "researcher answered — resuming")
                    return ans
                # A free-form thought the researcher injects WHILE the analyst is blocked also
                # answers the question — the UI sends everything as guidance, so the researcher
                # never has to distinguish 'answer' from 'steer'; any message unblocks the wait.
                guided = store.drain_guidance(job_id)
                if guided:
                    store.emit_event(job_id, "investigate", "researcher guided — resuming")
                    return " ".join(guided)
            now = time.monotonic()
            if now - last_beat >= _ASK_BEAT_S:
                with contextlib.suppress(Exception):
                    store.heartbeat(job_id)
                last_beat = now
            time.sleep(_ASK_POLL_S)
        # No answer within the ceiling — say so on the log; the agent proceeds + flags an unknown.
        with contextlib.suppress(Exception):
            store.emit_event(job_id, "investigate", "no researcher answer — proceeding")
        return None

    def guidance() -> list[str]:
        try:
            return store.drain_guidance(job_id)
        except Exception:
            return []

    return ask, guidance


def _run_job(job_id: str) -> int:
    """Child half of subprocess-per-job (job-orchestration-design.md §4): execute ONE stored job.

    Spawned by the runner (``autopsy runner``); loads the job from the store, reports progress +
    its own terminal state. A Python failure is REPORTED (``failed`` + the exception) — only a
    hard death (signal/OOM) leaves the terminal transition to the supervising runner.
    """
    import os
    import socket
    import threading
    import traceback

    from autopsy.jobs import JobStore, PgProgress
    from autopsy.jobs.execute import execute_job

    settings = get_settings()
    store = JobStore(settings.jobstore.database_url, pool_size=2)
    store.ensure_schema()
    heartbeat_stop = threading.Event()
    heartbeat_thread: threading.Thread | None = None
    try:
        job = store.get_payload(job_id)
        if job is None:
            print(f"unknown job {job_id!r}", file=sys.stderr)
            return 2

        # Double-execution guard (job-orchestration-design.md): atomically CLAIM this specific job
        # before touching it, so the fleet's SKIP-LOCKED loop skips it and two workers never run the
        # same job. The runner-spawned child inherits its runner's claim via AUTOPSY_CLAIM_OWNER
        # (the re-claim is then an idempotent refresh); a standalone ``run-job`` derives its own
        # owner id and claims a queued/orphaned row itself. A refusal (a LIVE worker already owns the
        # job, or it is terminal/staging/paused) exits non-zero WITHOUT executing.
        standalone = "AUTOPSY_CLAIM_OWNER" not in os.environ
        owner = os.environ.get("AUTOPSY_CLAIM_OWNER") or f"{socket.gethostname()}:{os.getpid()}"
        if not store.claim_specific(job_id, owner, stale_after_s=settings.jobstore.stale_after_s):
            print(
                f"job {job_id!r} is already owned by a live worker (or terminal/staging/paused) "
                "— refusing to double-run",
                file=sys.stderr,
            )
            return 3

        # A standalone child has no supervising runner to stamp its heartbeat, so it must prove its
        # OWN liveness — otherwise a quiet analyst turn longer than stale_after_s lets the fleet's
        # requeue sweep re-grab the job mid-run (the very race the claim above closes). The
        # runner-spawned child skips this: its runner already heartbeats it.
        if standalone:

            def _self_heartbeat() -> None:
                while not heartbeat_stop.wait(settings.jobstore.heartbeat_s):
                    with contextlib.suppress(Exception):
                        store.heartbeat(job_id)

            heartbeat_thread = threading.Thread(target=_self_heartbeat, daemon=True)
            heartbeat_thread.start()

        store.mark_running(job_id)
        progress = PgProgress(store, job_id)
        # Cooperative cancel: the child polls the store flag (set by POST /jobs/{id}/cancel) between
        # analyst turns and composes a graceful partial — no signal needed for a UI-driven stop.
        # Human-in-the-loop chat rides the same store: the analyst asks + the researcher guides.
        ask, guidance = _store_chat_callbacks(store, job_id)

        # Early terminal commit: the moment the pipeline reaches a terminal KB (before the slow
        # understand-narration + artifact write), mark the store so a SIGKILL during those keeps the
        # done-partial instead of reconciling to failed (fail_if_active won't touch a terminal row).
        def _commit_early(s: dict[str, object]) -> None:
            st = str(s.get("status", ""))
            if st in ("done", "done-partial", "failed"):
                with contextlib.suppress(Exception):
                    store.finish(job_id, st, result=s)

        try:
            summary = asyncio.run(
                execute_job(
                    job,
                    settings,
                    progress=progress,
                    cancel=lambda: store.is_cancel_requested(job_id),
                    ask=ask,
                    guidance=guidance,
                    on_terminal=_commit_early,
                )
            )
        except Exception as exc:
            store.finish(job_id, "failed", error=f"{exc}\n{traceback.format_exc(limit=8)}")
            print(f"job {job_id} failed: {exc}", file=sys.stderr)
            return 1
        status = summary.get("status", "done")
        # STEP 1.5 PAUSE is a NON-terminal rest, not a finish — the confirm endpoint requeues it.
        if status == "awaiting-confirmation":
            store.mark_awaiting(job_id, result=summary)
            return 0
        store.finish(
            job_id,
            status if status in ("done", "done-partial", "failed") else "done",
            result=summary,
        )
        return 0
    finally:
        heartbeat_stop.set()
        if heartbeat_thread is not None:
            heartbeat_thread.join(timeout=2)
        store.close()


def _setup_logging(level_name: str) -> None:
    """Configure root logging from a level name (flag or ``AUTOPSY_LOG_LEVEL`` env).

    Goes to STDERR so stdout stays the clean scriptable surface. At ``debug`` the investigate
    logger emits the full agent transcript (every tool call: read_slice/grep/deep_read/note…) so a
    long analysis is debuggable — what the agent examined, what it found, why it converged/looped."""
    import os

    name = (level_name or os.environ.get("AUTOPSY_LOG_LEVEL") or "warning").upper()
    level = getattr(logging, name, logging.WARNING)
    logging.basicConfig(
        level=level,
        stream=sys.stderr,
        format="[%(asctime)s] %(levelname)s %(name)s: %(message)s",
        force=True,  # override any prior basicConfig (e.g. the runner branch)
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="autopsy", description="artwork-autopsy CLI")
    parser.add_argument(
        "--log-level",
        default=None,
        choices=["debug", "info", "warning", "error", "critical"],
        help="log verbosity (stderr). debug = full agent transcript. Env: AUTOPSY_LOG_LEVEL.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_runner = sub.add_parser(
        "runner", help="job-store claim loop: one subprocess per claimed job (deploy unit)"
    )
    p_runner.add_argument(
        "--once", action="store_true", help="claim at most one job, then exit (manual drain/tests)"
    )
    p_run_job = sub.add_parser("run-job", help="execute ONE stored job in this process (child)")
    p_run_job.add_argument("job_id")
    p_analyze = sub.add_parser("analyze", help="run the static pipeline over an archive")
    p_analyze.add_argument("archive", type=Path)
    p_analyze.add_argument(
        "--no-llm",
        action="store_true",
        help="force the deterministic StubReasoner (graph + deep-read + synthesis run standalone)",
    )
    p_analyze.add_argument(
        "--context",
        default=None,
        help="conservator intake context (free text) — seeded as HUMAN-authority priors (DESIGN §9.1)",
    )
    p_analyze.add_argument(
        "--hint",
        action="append",
        dest="hints",
        metavar="KEY=VALUE",
        help="structured intake hint, e.g. --hint host_os=windows-xp --hint year=1999 "
        "(keys: host_os, runtime, year, artist, title, peripherals, network_notes, intended_behaviour)",
    )
    p_analyze.add_argument(
        "--yes",
        "-y",
        action="store_true",
        dest="assume_yes",
        help="skip the step-1.5 preflight confirmation (proceed even if a runtime installer is found)",
    )
    args = parser.parse_args(argv)
    _setup_logging(args.log_level)

    if args.cmd == "runner":
        from autopsy.jobs.runner import run_runner

        return run_runner(get_settings(), once=args.once)
    if args.cmd == "run-job":
        return _run_job(args.job_id)
    if args.cmd == "analyze":
        return asyncio.run(
            _analyze(
                args.archive,
                no_llm=args.no_llm,
                context=args.context,
                hints=args.hints,
                assume_yes=args.assume_yes,
            )
        )
    parser.error(f"unknown command {args.cmd!r}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
