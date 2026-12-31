"""Database abstraction supporting Supabase PostgreSQL (via psycopg) and SQLite WAL (SRS Section 6)."""

from __future__ import annotations

import logging
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Sequence

import config

logger = logging.getLogger("accessiscan.db")

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:  # pragma: no cover
    psycopg = None  # type: ignore[assignment]
    dict_row = None  # type: ignore[assignment]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalise_row(row: Any) -> dict[str, Any]:
    """Convert a sqlite3.Row or psycopg dict row into a plain dict with ISO string timestamps."""
    data = dict(row)
    for key, val in data.items():
        if isinstance(val, datetime):
            if val.tzinfo is None:
                val = val.replace(tzinfo=timezone.utc)
            data[key] = val.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return data


def _qmark_to_pyformat(sql: str) -> str:
    """Safely convert SQLite '?' placeholders to psycopg '%s', ignoring string literals."""
    out: list[str] = []
    in_single = False
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            out.append(ch)
            if in_single and i + 1 < n and sql[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            in_single = not in_single
        elif ch == "?" and not in_single:
            out.append("%s")
        elif ch == "%" and not in_single:
            out.append("%%")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


class _ResultWrapper:
    """Unified cursor result wrapper across PostgreSQL and SQLite."""

    def __init__(self, cursor: Any, is_postgres: bool, lastrowid: int | None = None):
        self._cursor = cursor
        self._is_postgres = is_postgres
        self.lastrowid = lastrowid if lastrowid is not None else getattr(cursor, "lastrowid", None)

    def fetchone(self) -> dict[str, Any] | None:
        row = self._cursor.fetchone()
        return _normalise_row(row) if row is not None else None

    def fetchall(self) -> list[dict[str, Any]]:
        rows = self._cursor.fetchall()
        return [_normalise_row(r) for r in rows]


class _ConnectionWrapper:
    """Unified connection wrapper exposing execute() / insert_returning_id() / executescript()."""

    def __init__(self, raw_conn: Any, backend: str):
        self._conn = raw_conn
        self.backend = backend
        self.is_postgres = backend == "postgres"

    def execute(self, sql: str, params: Sequence[Any] = ()) -> _ResultWrapper:
        if self.is_postgres:
            pg_sql = _qmark_to_pyformat(sql)
            cur = self._conn.cursor()
            cur.execute(pg_sql, params or None)
            return _ResultWrapper(cur, True)
        cur = self._conn.execute(sql, params)
        return _ResultWrapper(cur, False)

    def insert_returning_id(self, sql: str, params: Sequence[Any] = ()) -> int:
        """Execute an INSERT and return the generated primary key ID on both Postgres and SQLite."""
        clean_sql = sql.strip().rstrip(";")
        if self.is_postgres:
            if "RETURNING" not in clean_sql.upper():
                clean_sql = f"{clean_sql} RETURNING id"
            cur = self._conn.cursor()
            cur.execute(_qmark_to_pyformat(clean_sql), params or None)
            row = cur.fetchone()
            if not row:
                raise RuntimeError("INSERT ... RETURNING id returned no row.")
            return int(row["id"])
        cur = self._conn.execute(clean_sql, params)
        return int(cur.lastrowid)

    def executescript(self, sql: str) -> None:
        if self.is_postgres:
            with self._conn.cursor() as cur:
                cur.execute(sql)
        else:
            self._conn.executescript(sql)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()


SQLITE_SCHEMA_SQL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    student_id TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    google_id TEXT,
    role TEXT NOT NULL DEFAULT 'user',
    ai_enabled INTEGER NOT NULL DEFAULT 0,
    notify_finish INTEGER NOT NULL DEFAULT 1,
    notify_weekly INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL COLLATE NOCASE,
    ip_address TEXT NOT NULL,
    succeeded INTEGER NOT NULL DEFAULT 0,
    attempted_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS websites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    target_key TEXT NOT NULL,
    display_name TEXT NOT NULL,
    source_type TEXT NOT NULL CHECK (source_type IN ('url', 'upload')),
    created_at TEXT NOT NULL,
    UNIQUE(user_id, target_key, source_type),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    website_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    source_type TEXT NOT NULL CHECK (source_type IN ('url', 'upload')),
    submitted_target TEXT NOT NULL,
    viewport TEXT NOT NULL CHECK (viewport IN ('desktop', 'mobile')),
    status TEXT NOT NULL CHECK (status IN (
        'queued', 'fetching', 'analyzing', 'aggregating',
        'completed', 'completed_partial', 'failed', 'cancelled'
    )),
    ai_status TEXT NOT NULL DEFAULT 'disabled' CHECK (ai_status IN (
        'disabled', 'pending', 'running', 'done', 'unavailable'
    )),
    score INTEGER,
    is_partial INTEGER NOT NULL DEFAULT 0,
    engine_version TEXT NOT NULL,
    scorer_version TEXT NOT NULL,
    warning_message TEXT,
    error_code TEXT,
    error_message TEXT,
    suggested_action TEXT,
    page_title TEXT,
    final_url TEXT,
    http_status INTEGER,
    content_bytes INTEGER,
    not_tested_notes TEXT,
    manual_checklist_json TEXT NOT NULL DEFAULT '{}',
    barrier_released_at TEXT,
    barrier_duration_ms INTEGER,
    progress_pct INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS check_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id INTEGER NOT NULL,
    worker TEXT NOT NULL,
    thread_name TEXT,
    status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'completed', 'failed', 'timed_out')),
    started_at TEXT,
    finished_at TEXT,
    duration_ms INTEGER,
    issues_found INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    FOREIGN KEY (audit_id) REFERENCES audits(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS rule_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    category TEXT NOT NULL,
    wcag_ref TEXT NOT NULL,
    impact TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('passed', 'failed', 'needs_review', 'best_practice', 'not_applicable', 'not_tested')),
    weight INTEGER NOT NULL,
    element_count INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (audit_id) REFERENCES audits(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS issues (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    category TEXT NOT NULL,
    wcag_ref TEXT NOT NULL,
    wcag_level TEXT NOT NULL,
    impact TEXT NOT NULL CHECK (impact IN ('critical', 'serious', 'moderate', 'minor')),
    result_type TEXT NOT NULL CHECK (result_type IN ('violation', 'needs_review', 'best_practice')),
    selector TEXT NOT NULL,
    snippet TEXT NOT NULL,
    measured_json TEXT NOT NULL DEFAULT '{}',
    source TEXT NOT NULL DEFAULT 'heuristic',
    fingerprint TEXT NOT NULL,
    reviewed INTEGER NOT NULL DEFAULT 0,
    reviewed_at TEXT,
    FOREIGN KEY (audit_id) REFERENCES audits(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ai_recommendations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    issue_id INTEGER NOT NULL,
    explanation TEXT NOT NULL,
    suggested_html TEXT,
    alt_text TEXT,
    confidence TEXT,
    model TEXT,
    prompt_version TEXT,
    verified INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (issue_id) REFERENCES issues(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS password_resets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_audits_user_created ON audits(user_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_audits_website_created ON audits(website_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_issues_audit_impact ON issues(audit_id, impact);
CREATE INDEX IF NOT EXISTS idx_issues_fingerprint ON issues(fingerprint);
CREATE INDEX IF NOT EXISTS idx_check_runs_audit ON check_runs(audit_id);
CREATE INDEX IF NOT EXISTS idx_login_attempts_email_time ON login_attempts(email, attempted_at);
CREATE INDEX IF NOT EXISTS idx_ai_recommendations_issue ON ai_recommendations(issue_id);
CREATE INDEX IF NOT EXISTS idx_password_resets_user ON password_resets(user_id);
"""


def active_backend() -> str:
    return config.DB_BACKEND


def _ensure_postgres_ssl(dsn: str) -> str:
    """Supabase requires TLS; append sslmode=require if not explicitly present."""
    if "sslmode=" in dsn.lower():
        return dsn
    sep = "&" if "?" in dsn else "?"
    return f"{dsn}{sep}sslmode=require"


def get_connection(db_path: Path | None = None) -> _ConnectionWrapper:
    if config.DB_BACKEND == "postgres" and db_path is None:
        if not config.DATABASE_URL:
            raise RuntimeError(
                "DB_BACKEND is set to 'postgres' but DATABASE_URL is missing in .env. "
                "Copy the Session Pooler or Direct PostgreSQL URI from Supabase Dashboard -> Connect into .env."
            )
        if psycopg is None:
            raise RuntimeError("psycopg is not installed. Run: pip install psycopg[binary]")
        dsn = _ensure_postgres_ssl(config.DATABASE_URL)
        raw = psycopg.connect(dsn, row_factory=dict_row, connect_timeout=10, autocommit=False)
        return _ConnectionWrapper(raw, "postgres")

    path = Path(db_path or config.DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = sqlite3.connect(str(path), timeout=10.0, check_same_thread=False)
    raw.row_factory = sqlite3.Row
    raw.execute("PRAGMA foreign_keys = ON;")
    raw.execute("PRAGMA busy_timeout = 5000;")
    return _ConnectionWrapper(raw, "sqlite")


@contextmanager
def db_session(db_path: Path | None = None) -> Iterator[_ConnectionWrapper]:
    conn = get_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _load_postgres_schema() -> str:
    schema_file = config.BASE_DIR / "supabase" / "schema.sql"
    return schema_file.read_text(encoding="utf-8")


def init_db(db_path: Path | None = None) -> None:
    """Initialise schema and mark any interrupted active jobs as failed (SRS Section 7.2)."""
    try:
        config.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        logger.warning("Could not create upload directory %s: %s", config.UPLOAD_DIR, exc)

    if config.DB_BACKEND == "postgres" and db_path is None:
        try:
            with db_session() as conn:
                # Apply idempotent Supabase schema + RLS policies automatically if tables are absent
                existing = conn.execute(
                    "SELECT to_regclass('public.users') AS tbl"
                ).fetchone()
                if not existing or existing["tbl"] is None:
                    logger.info("Initialising Supabase PostgreSQL schema and RLS policies from supabase/schema.sql")
                    conn.executescript(_load_postgres_schema())
                # Only clean up interrupted jobs on long-running local servers (not per serverless cold start)
                if not config.IS_VERCEL:
                    conn.execute(
                        """
                        UPDATE audits
                        SET status = 'failed',
                            error_code = 'INTERNAL',
                            error_message = 'Audit was interrupted by a server restart.',
                            suggested_action = 'Please run the audit again.',
                            finished_at = ?
                        WHERE status IN ('queued', 'fetching', 'analyzing', 'aggregating')
                        """,
                        (utc_now_iso(),),
                    )
        except Exception as exc:
            logger.error("Could not initialise Supabase PostgreSQL database: %s", exc)
            raise
        return

    path = Path(db_path or config.DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    with db_session(path) as conn:
        conn.executescript(SQLITE_SCHEMA_SQL)
        conn.execute(
            """
            UPDATE audits
            SET status = 'failed',
                error_code = 'INTERNAL',
                error_message = 'Audit was interrupted by a server restart.',
                suggested_action = 'Please run the audit again.',
                finished_at = ?
            WHERE status IN ('queued', 'fetching', 'analyzing', 'aggregating')
            """,
            (utc_now_iso(),),
        )


def check_db_health() -> dict[str, Any]:
    """Return safe database connectivity metadata (never includes credentials or DSN)."""
    info: dict[str, Any] = {
        "backend": config.DB_BACKEND,
        "runtime": "vercel" if config.IS_VERCEL else "local",
        "database_url_configured": bool(config.DATABASE_URL),
        "connected": False,
    }
    try:
        with db_session() as conn:
            conn.execute("SELECT 1 AS ok").fetchone()
            if conn.is_postgres:
                rls_row = conn.execute(
                    """
                    SELECT COUNT(*) AS enabled_tables
                    FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'public'
                      AND c.relkind = 'r'
                      AND c.relrowsecurity = true
                      AND c.relname IN (
                          'users', 'login_attempts', 'websites', 'audits',
                          'check_runs', 'rule_results', 'issues',
                          'ai_recommendations', 'password_resets'
                      )
                    """
                ).fetchone()
                info["rls_enabled_tables"] = int(rls_row["enabled_tables"]) if rls_row else 0
            info["connected"] = True
    except Exception as exc:
        info["error"] = exc.__class__.__name__
    return info
