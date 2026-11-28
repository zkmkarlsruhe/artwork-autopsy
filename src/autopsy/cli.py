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
from pathlib import Path
from typing import TYPE_CHECKING, Any

from autopsy.ai.throttle import model_trace
from autopsy.ai.understand import (
    LLMUnderstander,
    StubUnderstander,
    render_understand_md,
)
from autopsy.composition import compose_pipeline, translate_artist_notes_if
from autopsy.config import get_settings
from autopsy.domain.kb import build_kb
from autopsy.domain.model import (
    Job,
    JobContext,
    JobStatus,
    KBDoc,
    SourceInfo,
)
from autopsy.domain.pipeline import run_pipeline
from autopsy.domain.ports import NullSessionHost
from autopsy.domain.preflight import PreflightReport
from autopsy.domain.runbook import build_runbook, build_suggestions
from autopsy.report.artifacts import write_artifacts
from autopsy.storage import build_storage

if TYPE_CHECKING:  # the concrete store is imported lazily inside _run_job (child-only dependency)
    pass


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


class CliSessionHost(NullSessionHost):
    """The TTY/stdin :class:`~autopsy.domain.ports.SessionHost`: stderr progress, a blocking y/N
    preflight confirm, and inline answers to the analyst's questions. Unsolicited guidance + durable
    scope memory have no channel in a blocking CLI (that is the web's job) — those inherit the
    :class:`NullSessionHost` no-ops."""

    def __init__(self, *, archive_name: str, assume_yes: bool, cancelled: asyncio.Event) -> None:
        super().__init__(_StderrProgress())
        self._archive_name = archive_name
        self._assume_yes = assume_yes
        self._cancelled = cancelled

    def interactive(self) -> bool:
        return True  # a TTY researcher can answer inline; a non-TTY simply gets None per ask

    def preflight_mode(self) -> str:
        return "sync"

    def cancelled(self) -> bool:
        return self._cancelled.is_set()

    def confirm_installer(self, report: PreflightReport) -> bool:
        print("\n" + "=" * 72 + f"\nPREFLIGHT — {self._archive_name}\n" + "=" * 72, file=sys.stderr)
        print(report.message, file=sys.stderr)
        if self._assume_yes:
            print("\n[--yes] proceeding.", file=sys.stderr)
            return True
        if not sys.stdin.isatty():
            print(
                "\nNot a TTY — re-run with --yes to proceed, or upload the artwork's own files.",
                file=sys.stderr,
            )
            return False
        return input("\nProceed with the analysis anyway? [y/N] ").strip().lower() in ("y", "yes")

    def ask(self, question: str) -> str | None:
        if not sys.stdin.isatty():
            return None
        print("\n" + "-" * 72 + "\nANALYST ASKS:\n" + question + "\n" + "-" * 72, file=sys.stderr)
        try:
            answer = input("your answer (blank to skip): ").strip()
        except EOFError:
            return None
        return answer or None


async def _analyze(
    archive: Path,
    *,
    no_llm: bool = False,
    context: str | None = None,
    hints: list[str] | None = None,
    assume_yes: bool = False,
    offline_identity: bool = False,
) -> int:
    settings = get_settings()
    storage = build_storage(settings)
    job_id = f"job-cli-{archive.stem}"
    # Stage the archive into the job workspace so the static tools find it. Start from a CLEAN
    # workspace so a prior run's extracted tree never contaminates the cross-reference scan.
    ws = Path(storage.workspace_path(job_id))
    for stale in ws.glob(f"{archive.name}.unpacked"):
        shutil.rmtree(stale, ignore_errors=True)
    shutil.copyfile(archive, ws / archive.name)
    job = Job(
        job_id=job_id,
        source=SourceInfo(key="local", filename=archive.name),
        workspace=str(ws),
        status=JobStatus.QUEUED,
        context=_build_context(context, hints),
        offline_identity=offline_identity,
    )
    comp = compose_pipeline(settings, no_llm=no_llm)
    use_llm = comp.use_llm
    # No caps on the analysis (agentic-investigation-design.md): it runs until coherent or the
    # researcher cancels. Ctrl-C / SIGTERM sets the cooperative cancel → the analyst composes a
    # PARTIAL report from what it found so far (never a lost run). A stderr heartbeat shows churn.
    cancelled = asyncio.Event()

    def _on_signal() -> None:
        print("\ncancelling — composing partial report…", file=sys.stderr, flush=True)
        cancelled.set()

    loop = asyncio.get_running_loop()
    for _sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):  # add_signal_handler is POSIX-only
            loop.add_signal_handler(_sig, _on_signal)

    # STEP 1.5 preflight + HITL chat ride the ONE SessionHost port (P3): CliSessionHost = stderr
    # progress, blocking y/N confirm (--yes auto, non-TTY stops with the note), inline TTY answers.
    host = CliSessionHost(archive_name=archive.name, assume_yes=assume_yes, cancelled=cancelled)
    kb = await run_pipeline(
        job,
        reasoner=comp.reasoner,
        storage=storage,
        deep_reader=comp.deep_reader,
        dispatcher=comp.dispatcher,
        analysis=comp.analysis,
        limits=comp.limits,
        host=host,
    )
    if "preflight: analysis not run" in (kb.verdict or ""):
        print(kb.verdict, file=sys.stderr)
        return 3
    translate_artist_notes_if(kb, settings, use_llm=use_llm)
    bundle = build_kb(kb)
    runbook = build_runbook(kb)
    suggestions = build_suggestions(kb)
    # Understand doc: narrate over the behavior map (LLM-assisted when enabled, template otherwise).
    # The kb/70-understand.md twin rides in the bundle; analysis/understand.md is written below.
    understander = LLMUnderstander(settings) if use_llm else StubUnderstander()
    understand_doc = await understander.narrate(kb)
    understand_md = render_understand_md(understand_doc)
    bundle.docs.append(KBDoc(name="70-understand.md", title="Understand", body=understand_md))
    # Which model answered + every retry/fallback — drained AFTER the narration (its calls too).
    bundle.manifest.phase_trace.extend(model_trace())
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
    heartbeat_stop = threading.Event()
    heartbeat_thread: threading.Thread | None = None
    workspace: list[Any] = []  # the held workspace-lock connection (shared with the heartbeat)
    try:
        # Inside the try: a failure here must still reach store.close() below — an unclosed pool is
        # torn down by its __del__ at interpreter shutdown, which joins worker threads and raises
        # PythonFinalizationError on top of the real error. Pool only, never the DDL: the schema
        # is the runner's/API's startup job, and DDL here blocked the fleet's heartbeats.
        store.open()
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
        owner = os.environ.get("AUTOPSY_CLAIM_OWNER") or f"{socket.gethostname()}:{os.getpid()}"
        if not store.claim_specific(job_id, owner, stale_after_s=settings.jobstore.stale_after_s):
            print(
                f"job {job_id!r} is already owned by a live worker (or terminal/staging/paused) "
                "— refusing to double-run",
                file=sys.stderr,
            )
            return 3
        # The claim IDENTITY (owner + attempt) this child now holds. Every child-side store
        # transition is gated on it so an orphaned prior attempt (already requeued and re-claimed by
        # another worker) can never overwrite the live claim's row. The runner-spawned child inherits
        # its runner's attempt via env; a standalone child reads back the attempt its claim just set.
        attempt_env = os.environ.get("AUTOPSY_CLAIM_ATTEMPT")
        if attempt_env is not None:
            claim_attempt: int | None = int(attempt_env)
        else:
            claimed_row = store.get_job(job_id)
            claim_attempt = int(claimed_row["attempt"]) if claimed_row else None

        # The child's own fenced heartbeat: it proves the child's liveness (a standalone child has
        # no runner to do it — a quiet analyst turn longer than stale_after_s would let the sweep
        # re-grab the job mid-run) AND it checks the claim is still this attempt's. A superseded
        # attempt (swept, re-claimed, resubmitted) stops itself at once: it must not keep running,
        # asking questions and writing into the workspace the new attempt now owns.
        def _self_heartbeat() -> None:
            while not heartbeat_stop.wait(settings.jobstore.heartbeat_s):
                try:
                    ours = store.heartbeat(job_id, owner=owner, attempt=claim_attempt)
                except Exception as exc:
                    print(f"job {job_id}: child heartbeat failed ({exc})", file=sys.stderr)
                    continue
                if not ours:
                    print(
                        f"job {job_id}: attempt {claim_attempt} superseded — stopping",
                        file=sys.stderr,
                    )
                    _stop_superseded()
                # The workspace lock lives on its connection: a database restart drops it
                # silently. Re-take it, or stop — another attempt may hold the workspace now.
                if workspace:
                    try:
                        workspace[0].execute("SELECT 1")
                    except Exception:
                        again = store.lock_workspace(job_id, wait_s=0)
                        if again is None:
                            print(f"job {job_id}: workspace lock lost — stopping", file=sys.stderr)
                            _stop_superseded()
                        workspace[0] = again

        heartbeat_thread = threading.Thread(target=_self_heartbeat, daemon=True)
        heartbeat_thread.start()

        # One attempt in the workspace at a time: a superseded attempt that has not noticed yet
        # still holds the lock; wait for it to stop (one fenced heartbeat period) before touching
        # the unpacked tree and the reports.
        lock = store.lock_workspace(job_id, wait_s=float(settings.jobstore.stale_after_s))
        if lock is None:
            print(
                f"job {job_id!r}: workspace still held by another attempt — not running",
                file=sys.stderr,
            )
            return 3
        workspace.append(lock)

        store.mark_running(job_id, owner=owner, attempt=claim_attempt)
        # ONE store-backed SessionHost (P3): progress, cooperative cancel (POST /jobs/{id}/cancel),
        # the ask/guidance HITL chat, durable network-scope memory, async preflight persist, and the
        # early terminal commit (a SIGKILL during the slow narration/artifact-write then keeps the
        # done-partial) — all behind the one port the pipeline takes.
        from autopsy.jobs.session_host import StoreSessionHost

        host = StoreSessionHost(
            store,
            job_id,
            progress=PgProgress(store, job_id, owner=owner, attempt=claim_attempt),
            reports_path=build_storage(settings).reports_path(job_id),
            owner=owner,
            attempt=claim_attempt,
        )

        try:
            summary = asyncio.run(execute_job(job, settings, host=host))
        except Exception as exc:
            store.finish(
                job_id,
                "failed",
                error=f"{exc}\n{traceback.format_exc(limit=8)}",
                owner=owner,
                attempt=claim_attempt,
            )
            print(f"job {job_id} failed: {exc}", file=sys.stderr)
            return 1
        status = summary.get("status", "done")
        # STEP 1.5 PAUSE is a NON-terminal rest, not a finish — the confirm endpoint requeues it.
        if status == "awaiting-confirmation":
            store.mark_awaiting(job_id, result=summary, owner=owner, attempt=claim_attempt)
            return 0
        artifacts_error = summary.get("artifacts_error")
        applied = store.finish(
            job_id,
            status if status in ("done", "done-partial", "failed") else "done",
            result=summary,
            error=f"artifacts-failed: {artifacts_error}" if artifacts_error else None,
            owner=owner,
            attempt=claim_attempt,
        )
        if not applied:
            print(f"job {job_id}: result not recorded — attempt superseded", file=sys.stderr)
        return 0
    finally:
        heartbeat_stop.set()
        if heartbeat_thread is not None:
            heartbeat_thread.join(timeout=2)
        for conn in workspace:
            with contextlib.suppress(Exception):
                conn.close()
        store.close()


def _stop_superseded() -> None:
    """End a superseded run-job child NOW, with its tool subprocesses (an extractor still writing
    into the workspace): the runner starts the child as its own process group; a standalone child
    shares its shell's group, so its descendants are found through /proc."""
    import os
    import signal

    me = os.getpid()
    if os.getpgrp() == me:
        with contextlib.suppress(OSError):
            os.killpg(me, signal.SIGKILL)
    parent: dict[int, int] = {}
    for stat in Path("/proc").glob("[0-9]*/stat"):
        with contextlib.suppress(OSError, ValueError, IndexError):
            # ``pid (comm) state ppid …`` — comm may hold spaces/parens: split after the last ')'
            text = stat.read_text()
            parent[int(stat.parent.name)] = int(text.rsplit(")", 1)[1].split()[1])
    doomed, frontier = set(), {me}
    while frontier:
        frontier = {p for p, pp in parent.items() if pp in frontier} - doomed
        doomed |= frontier
    for pid in doomed:
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGKILL)
    os._exit(4)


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
    p_analyze.add_argument(
        "--offline-identity",
        action="store_true",
        help="no external catalogue searches: identity clues (names, titles) are not looked up in "
        "the Internet Archive / Wikidata / Open Library (a configured LLM still reads them)",
    )
    p_pdf = sub.add_parser(
        "report-pdf",
        help="(re)export the reports from a written record, without re-running the analysis: "
        "the technical annex (report.pdf) and the researcher report (researcher-report.html/.pdf, "
        "next to it)",
    )
    p_pdf.add_argument("record", type=Path, help="the job's analysis/ dir or its manifest.json")
    p_pdf.add_argument(
        "-o", "--output", type=Path, default=None, help="PDF path (default: next to it)"
    )
    p_rr = sub.add_parser(
        "rerender",
        help="rebuild the deterministic parts of a written record (base, runbook, suggestions, "
        "verdict, requirements, KB docs, reports) with the current code — no model call; the "
        "narrative is kept and the old record copied read-only to <analysis>.pre-rerender-<date>/",
    )
    p_rr.add_argument("record", type=Path, help="the job's analysis/ dir or its manifest.json")
    p_rr.add_argument(
        "--workspace",
        type=Path,
        default=None,
        help="the unpacked tree (default: the drive's unpacked/ next to analysis/)",
    )
    p_rr.add_argument("--no-pdf", action="store_true", help="skip the PDF export")
    args = parser.parse_args(argv)
    _setup_logging(args.log_level)

    if args.cmd == "runner":
        from autopsy.jobs.runner import run_runner

        return run_runner(get_settings(), once=args.once)
    if args.cmd == "run-job":
        return _run_job(args.job_id)
    if args.cmd == "report-pdf":
        from autopsy.report.pdf import export_report_pdf, export_researcher_report

        annex = export_report_pdf(args.record, args.output)
        print(export_researcher_report(args.record, annex.parent))
        print(annex)
        return 0
    if args.cmd == "rerender":
        from autopsy.report.rerender import rerender

        out = rerender(args.record, workspace=args.workspace, pdf=not args.no_pdf)
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "analyze":
        return asyncio.run(
            _analyze(
                args.archive,
                no_llm=args.no_llm,
                context=args.context,
                hints=args.hints,
                assume_yes=args.assume_yes,
                offline_identity=args.offline_identity,
            )
        )
    parser.error(f"unknown command {args.cmd!r}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
