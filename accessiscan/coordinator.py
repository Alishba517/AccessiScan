"""Multithreaded Audit Coordinator with threading.Barrier(N+1), Lock, timeout & job queue (CR-01 to CR-07)."""

from __future__ import annotations

import json
import logging
import queue
import threading
import time
from typing import Callable

import config
from accessiscan.db import db_session, utc_now_iso
from accessiscan.fetcher import fetch_url_safely
from accessiscan.snapshot import PageSnapshot, build_snapshot
from accessiscan.validator import ValidationError
from accessiscan.workers import CheckWorker, IssueFinding, WorkerResult, default_workers

logger = logging.getLogger("accessiscan.coordinator")


def calculate_score(rule_outcomes: dict[str, tuple[str, int]]) -> int | None:
    """SRS Section 4.7 scoring formula.

    Weights: critical 10, serious 7, moderate 3, minor 1.
    Score = round(100 * passed_weight / (passed_weight + failed_weight)).
    Needs-review, best-practice, and not-applicable results do not affect score.
    """
    passed_weight = 0
    failed_weight = 0
    for rule_id, (outcome, _count) in rule_outcomes.items():
        if outcome not in ("passed", "failed"):
            continue
        meta = config.RULE_WEIGHTS.get(rule_id)
        if not meta:
            continue
        weight = config.IMPACT_WEIGHTS.get(str(meta["impact"]), 1)
        if outcome == "passed":
            passed_weight += weight
        elif outcome == "failed":
            failed_weight += weight
    total = passed_weight + failed_weight
    if total == 0:
        return None
    return round(100 * passed_weight / total)


def run_checks_with_barrier(
    snapshot: PageSnapshot,
    workers: list[CheckWorker],
    timeout: float = config.WORKER_BARRIER_TIMEOUT_SECONDS,
    on_worker_update: Callable[[str, str, str, str | None, str | None, int | None, int, str | None], None] | None = None,
) -> tuple[dict[str, WorkerResult], dict[str, str], dict[str, dict], int, str]:
    """Reference SRS Section 5.3 barrier implementation.

    Creates a fresh threading.Barrier(len(workers) + 1) per audit.
    Shared results protected by Lock; late results discarded after barrier release.
    """
    results: dict[str, WorkerResult] = {}
    errors: dict[str, str] = {}
    timings: dict[str, dict] = {}
    barrier_released = threading.Event()
    lock = threading.Lock()
    barrier = threading.Barrier(len(workers) + 1)
    coord_start = time.perf_counter()

    def task(worker: CheckWorker) -> None:
        t_start_iso = utc_now_iso()
        t0 = time.perf_counter()
        thread_name = threading.current_thread().name
        if on_worker_update:
            on_worker_update(worker.name, thread_name, "running", t_start_iso, None, None, 0, None)
        try:
            found = worker.run(snapshot)
            dur_ms = int((time.perf_counter() - t0) * 1000)
            t_end_iso = utc_now_iso()
            with lock:
                if barrier_released.is_set():
                    # CR-05: discard late results after barrier breaks
                    logger.warning("Discarding late result from worker=%s", worker.name)
                    return
                results[worker.name] = found
                timings[worker.name] = {
                    "thread_name": thread_name,
                    "status": "completed",
                    "started_at": t_start_iso,
                    "finished_at": t_end_iso,
                    "duration_ms": dur_ms,
                    "issues_found": len(found.issues),
                    "error": None,
                }
            if on_worker_update:
                on_worker_update(worker.name, thread_name, "completed", t_start_iso, t_end_iso, dur_ms, len(found.issues), None)
        except Exception as exc:
            dur_ms = int((time.perf_counter() - t0) * 1000)
            t_end_iso = utc_now_iso()
            err_text = repr(exc)
            with lock:
                if barrier_released.is_set():
                    return
                errors[worker.name] = err_text
                timings[worker.name] = {
                    "thread_name": thread_name,
                    "status": "failed",
                    "started_at": t_start_iso,
                    "finished_at": t_end_iso,
                    "duration_ms": dur_ms,
                    "issues_found": 0,
                    "error": err_text,
                }
            if on_worker_update:
                on_worker_update(worker.name, thread_name, "failed", t_start_iso, t_end_iso, dur_ms, 0, err_text)
        finally:
            try:
                barrier.wait()
            except threading.BrokenBarrierError:
                pass

    threads = []
    for w in workers:
        t = threading.Thread(target=task, args=(w,), name=f"worker-{w.name}", daemon=True)
        threads.append(t)
        t.start()

    try:
        barrier.wait(timeout=timeout)
    except threading.BrokenBarrierError:
        pass
    finally:
        with lock:
            barrier_released.set()

    barrier_released_iso = utc_now_iso()
    barrier_duration_ms = int((time.perf_counter() - coord_start) * 1000)

    with lock:
        done = dict(results)
        failed = dict(errors)
        for w in workers:
            if w.name not in done and w.name not in failed:
                failed[w.name] = "timeout"
                timings[w.name] = {
                    "thread_name": f"worker-{w.name}",
                    "status": "timed_out",
                    "started_at": timings.get(w.name, {}).get("started_at", barrier_released_iso),
                    "finished_at": barrier_released_iso,
                    "duration_ms": barrier_duration_ms,
                    "issues_found": 0,
                    "error": f"Worker exceeded {timeout:.0f}s barrier timeout.",
                }
                if on_worker_update:
                    on_worker_update(
                        w.name,
                        f"worker-{w.name}",
                        "timed_out",
                        timings[w.name]["started_at"],
                        barrier_released_iso,
                        barrier_duration_ms,
                        0,
                        timings[w.name]["error"],
                    )

    logger.info(
        "Barrier released: completed=%d failed_or_timeout=%d duration_ms=%d",
        len(done),
        len(failed),
        barrier_duration_ms,
    )
    return done, failed, timings, barrier_duration_ms, barrier_released_iso


def _merge_and_dedupe(results: dict[str, WorkerResult]) -> tuple[list[IssueFinding], dict[str, tuple[str, int]]]:
    """Merge worker findings and de-duplicate by fingerprint (FR-31)."""
    seen_fp: set[str] = set()
    merged_issues: list[IssueFinding] = []
    merged_outcomes: dict[str, tuple[str, int]] = {}

    for wr in results.values():
        merged_outcomes.update(wr.rule_outcomes)
        for issue in wr.issues:
            fp = issue.fingerprint
            if fp in seen_fp:
                continue
            seen_fp.add(fp)
            merged_issues.append(issue)

    return merged_issues, merged_outcomes


class AuditJobManager:
    """Bounded FIFO job queue running at most MAX_CONCURRENT_AUDITS (2) audits simultaneously (CR-06)."""

    def __init__(self, max_concurrent: int = config.MAX_CONCURRENT_AUDITS):
        self._queue: queue.Queue[dict] = queue.Queue()
        self._cancelled: set[int] = set()
        self._cancel_lock = threading.Lock()
        self._max_concurrent = max_concurrent
        self._started = False
        self._start_lock = threading.Lock()

    def ensure_started(self) -> None:
        with self._start_lock:
            if self._started:
                return
            for i in range(self._max_concurrent):
                t = threading.Thread(target=self._dispatcher_loop, name=f"audit-slot-{i + 1}", daemon=True)
                t.start()
            self._started = True

    def enqueue(self, job: dict) -> None:
        if config.IS_VERCEL:
            # Serverless runtimes freeze daemon threads after response returns.
            self.run_sync(job)
            return
        self.ensure_started()
        self._queue.put(job)

    def run_sync(self, job: dict) -> None:
        """Run Capture -> 6 parallel worker threads + Barrier -> single DB transaction synchronously."""
        try:
            self._execute_job(job, persist_live_updates=False)
        except Exception as exc:
            logger.exception("Unhandled error executing audit_id=%s", job.get("audit_id"))
            audit_id = job.get("audit_id")
            if audit_id:
                with db_session() as conn:
                    conn.execute(
                        """
                        UPDATE audits
                        SET status = 'failed', error_code = 'INTERNAL',
                            error_message = ?, suggested_action = 'Please retry the audit.',
                            finished_at = ?
                        WHERE id = ?
                        """,
                        (f"Unexpected engine error: {exc}", utc_now_iso(), audit_id),
                    )
        finally:
            self.clear_cancel(job.get("audit_id", -1))

    def cancel(self, audit_id: int) -> None:
        with self._cancel_lock:
            self._cancelled.add(audit_id)

    def is_cancelled(self, audit_id: int) -> bool:
        with self._cancel_lock:
            return audit_id in self._cancelled

    def clear_cancel(self, audit_id: int) -> None:
        with self._cancel_lock:
            self._cancelled.discard(audit_id)

    def _dispatcher_loop(self) -> None:
        while True:
            job = self._queue.get()
            try:
                self._execute_job(job)
            except Exception as exc:
                logger.exception("Unhandled error executing audit_id=%s", job.get("audit_id"))
                audit_id = job.get("audit_id")
                if audit_id:
                    with db_session() as conn:
                        conn.execute(
                            """
                            UPDATE audits
                            SET status = 'failed', error_code = 'INTERNAL',
                                error_message = ?, suggested_action = 'Please retry the audit.',
                                finished_at = ?
                            WHERE id = ?
                            """,
                            (f"Unexpected engine error: {exc}", utc_now_iso(), audit_id),
                        )
            finally:
                self.clear_cancel(job.get("audit_id", -1))
                self._queue.task_done()

    def _execute_job(self, job: dict, persist_live_updates: bool = True) -> None:
        audit_id: int = job["audit_id"]
        source_type: str = job["source_type"]
        target: str = job["target"]
        viewport: str = job["viewport"]
        uploaded_html: str | None = job.get("uploaded_html")
        resolve_dns: bool = job.get("resolve_dns", True)

        if self.is_cancelled(audit_id):
            return

        # Stage 1: Fetch / Capture snapshot
        if persist_live_updates:
            with db_session() as conn:
                conn.execute(
                    "UPDATE audits SET status = 'fetching', progress_pct = 15, started_at = ? WHERE id = ?",
                    (utc_now_iso(), audit_id),
                )
        started_iso = utc_now_iso()

        try:
            external_css: list[str] = []
            warnings: list[str] = []
            http_status: int | None = None
            final_url = target

            if source_type == "url":
                fetch_res = fetch_url_safely(target, resolve_dns=resolve_dns)
                html = fetch_res.html
                final_url = fetch_res.final_url
                http_status = fetch_res.status_code
                content_bytes = fetch_res.content_bytes
                external_css = fetch_res.external_css
                warnings.extend(fetch_res.warnings)
            else:
                html = uploaded_html or ""
                content_bytes = len(html.encode("utf-8"))
                warnings.append(
                    "Uploaded HTML files are audited with scripts and network access disabled. "
                    "Linked CSS or images may be missing, so contrast and image results can be incomplete."
                )

            snapshot = build_snapshot(
                html=html,
                source_type=source_type,
                url=final_url,
                viewport=viewport,
                external_css=external_css,
            )
        except ValidationError as exc:
            with db_session() as conn:
                conn.execute(
                    """
                    UPDATE audits
                    SET status = 'failed', error_code = ?, error_message = ?,
                        suggested_action = ?, progress_pct = 100, finished_at = ?
                    WHERE id = ?
                    """,
                    (exc.code, exc.message, exc.suggested_action, utc_now_iso(), audit_id),
                )
            return

        if self.is_cancelled(audit_id):
            return

        # Stage 2: Parallel worker analysis with Barrier(N+1)
        workers = default_workers()
        if persist_live_updates:
            with db_session() as conn:
                conn.execute(
                    """
                    UPDATE audits
                    SET status = 'analyzing', progress_pct = 30, page_title = ?, final_url = ?,
                        http_status = ?, content_bytes = ?, warning_message = ?, not_tested_notes = ?
                    WHERE id = ?
                    """,
                    (
                        snapshot.page_title or final_url,
                        final_url,
                        http_status,
                        content_bytes,
                        " ".join(warnings) if warnings else None,
                        json.dumps(list(snapshot.not_tested)),
                        audit_id,
                    ),
                )
                for w in workers:
                    conn.execute(
                        "INSERT INTO check_runs (audit_id, worker, status) VALUES (?, ?, 'pending')",
                        (audit_id, w.name),
                    )

        progress_lock = threading.Lock()
        completed_counter = {"n": 0}

        def update_worker_row(
            worker_name: str,
            thread_name: str,
            status: str,
            started_at: str | None,
            finished_at: str | None,
            duration_ms: int | None,
            issues_found: int,
            error: str | None,
        ) -> None:
            if not persist_live_updates:
                return
            with db_session() as conn:
                conn.execute(
                    """
                    UPDATE check_runs
                    SET thread_name = ?, status = ?, started_at = COALESCE(?, started_at),
                        finished_at = ?, duration_ms = ?, issues_found = ?, error = ?
                    WHERE audit_id = ? AND worker = ?
                    """,
                    (thread_name, status, started_at, finished_at, duration_ms, issues_found, error, audit_id, worker_name),
                )
                if status in ("completed", "failed", "timed_out"):
                    with progress_lock:
                        completed_counter["n"] += 1
                        pct = 30 + int((completed_counter["n"] / len(workers)) * 55)
                    conn.execute("UPDATE audits SET progress_pct = ? WHERE id = ?", (pct, audit_id))

        done, failed, timings, barrier_ms, barrier_iso = run_checks_with_barrier(
            snapshot=snapshot,
            workers=workers,
            timeout=config.WORKER_BARRIER_TIMEOUT_SECONDS,
            on_worker_update=update_worker_row if persist_live_updates else None,
        )

        if self.is_cancelled(audit_id):
            return

        # Stage 3: Aggregate & save in ONE transaction after the barrier (SRS Section 6)
        merged_issues, merged_outcomes = _merge_and_dedupe(done)
        is_partial = 1 if failed else 0
        score = calculate_score(merged_outcomes)
        final_status = "completed_partial" if is_partial else "completed"

        with db_session() as conn:
            if not persist_live_updates:
                conn.execute("DELETE FROM check_runs WHERE audit_id = ?", (audit_id,))
                for w in workers:
                    tinfo = timings.get(w.name, {})
                    conn.execute(
                        """
                        INSERT INTO check_runs (
                            audit_id, worker, thread_name, status, started_at,
                            finished_at, duration_ms, issues_found, error
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            audit_id,
                            w.name,
                            tinfo.get("thread_name"),
                            tinfo.get("status", "failed"),
                            tinfo.get("started_at"),
                            tinfo.get("finished_at"),
                            tinfo.get("duration_ms"),
                            tinfo.get("issues_found", 0),
                            tinfo.get("error"),
                        ),
                    )
            else:
                conn.execute(
                    "UPDATE audits SET status = 'aggregating', progress_pct = 92 WHERE id = ?",
                    (audit_id,),
                )
            # Clear prior rule_results / issues defensively (never half-saved)
            conn.execute("DELETE FROM rule_results WHERE audit_id = ?", (audit_id,))
            conn.execute("DELETE FROM issues WHERE audit_id = ?", (audit_id,))

            for rule_id, (outcome, el_count) in merged_outcomes.items():
                meta = config.RULE_WEIGHTS.get(rule_id, {"category": "names", "impact": "minor", "wcag": "4.1.2"})
                weight = config.IMPACT_WEIGHTS.get(str(meta["impact"]), 1)
                conn.execute(
                    """
                    INSERT INTO rule_results (audit_id, rule_id, category, wcag_ref, impact, outcome, weight, element_count)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (audit_id, rule_id, str(meta["category"]), str(meta["wcag"]), str(meta["impact"]), outcome, weight, el_count),
                )

            # Record failed/timed-out workers explicitly (FR-45: never shown as no issues)
            for worker_name, err in failed.items():
                conn.execute(
                    """
                    INSERT INTO rule_results (audit_id, rule_id, category, wcag_ref, impact, outcome, weight, element_count)
                    VALUES (?, ?, ?, ?, 'serious', 'not_tested', 0, 0)
                    """,
                    (audit_id, f"worker-{worker_name}", worker_name, "N/A"),
                )

            for issue in merged_issues:
                conn.execute(
                    """
                    INSERT INTO issues (
                        audit_id, rule_id, category, wcag_ref, wcag_level, impact,
                        result_type, selector, snippet, measured_json, source, fingerprint
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        audit_id,
                        issue.rule_id,
                        issue.category,
                        issue.wcag_ref,
                        issue.wcag_level,
                        issue.impact,
                        issue.result_type,
                        issue.selector,
                        issue.snippet,
                        json.dumps(issue.measured),
                        issue.source,
                        issue.fingerprint,
                    ),
                )

            conn.execute(
                """
                UPDATE audits
                SET status = ?, score = ?, is_partial = ?,
                    page_title = COALESCE(?, page_title),
                    final_url = COALESCE(?, final_url),
                    http_status = COALESCE(?, http_status),
                    content_bytes = COALESCE(?, content_bytes),
                    warning_message = COALESCE(?, warning_message),
                    not_tested_notes = COALESCE(?, not_tested_notes),
                    started_at = COALESCE(started_at, ?),
                    barrier_released_at = ?, barrier_duration_ms = ?,
                    progress_pct = 100, finished_at = ?
                WHERE id = ?
                """,
                (
                    final_status,
                    score,
                    is_partial,
                    snapshot.page_title or final_url,
                    final_url,
                    http_status,
                    content_bytes,
                    " ".join(warnings) if warnings else None,
                    json.dumps(list(snapshot.not_tested)),
                    started_iso,
                    barrier_iso,
                    barrier_ms,
                    utc_now_iso(),
                    audit_id,
                ),
            )


job_manager = AuditJobManager()
