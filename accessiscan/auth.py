"""Authentication, password hashing, lockout (FR-01 to FR-04, FR-09), and CSRF helpers."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import abort, g, jsonify, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

import config
from accessiscan.db import db_session, utc_now_iso

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def hash_password(password: str) -> str:
    """Hash password with scrypt (strong KDF in Werkzeug, no external C deps)."""
    return generate_password_hash(password, method="scrypt")


def verify_password(stored_hash: str, password: str) -> bool:
    return check_password_hash(stored_hash, password)


def validate_registration(name: str, email: str, password: str, confirm: str | None = None) -> list[str]:
    errors: list[str] = []
    if not name or len(name.strip()) < 2:
        errors.append("Please enter your full name (at least 2 characters).")
    if not email or not EMAIL_RE.match(email.strip()):
        errors.append("Please enter a valid email address.")
    if not password or len(password) < config.MIN_PASSWORD_LENGTH:
        errors.append(f"Password must be at least {config.MIN_PASSWORD_LENGTH} characters long.")
    if confirm is not None and password != confirm:
        errors.append("Passwords do not match.")
    return errors


def is_login_locked(email: str) -> bool:
    """FR-04: Lock or delay login after 5 failed attempts in 15 minutes."""
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=config.LOGIN_WINDOW_MINUTES)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    with db_session() as conn:
        row = conn.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM login_attempts
            WHERE LOWER(email) = LOWER(?) AND succeeded = 0 AND attempted_at >= ?
            """,
            (email.strip().lower(), cutoff),
        ).fetchone()
    return bool(row and row["cnt"] >= config.LOGIN_MAX_FAILURES)


def record_login_attempt(email: str, ip_address: str, succeeded: bool) -> None:
    with db_session() as conn:
        conn.execute(
            "INSERT INTO login_attempts (email, ip_address, succeeded, attempted_at) VALUES (?, ?, ?, ?)",
            (email.strip().lower(), ip_address or "unknown", 1 if succeeded else 0, utc_now_iso()),
        )
        if succeeded:
            # Clear prior failed attempts after a valid login
            conn.execute(
                "DELETE FROM login_attempts WHERE LOWER(email) = LOWER(?) AND succeeded = 0",
                (email.strip().lower(),),
            )


def get_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


def verify_csrf_token() -> bool:
    expected = session.get("csrf_token")
    if not expected:
        return False
    supplied = (
        request.headers.get("X-CSRF-Token")
        or request.form.get("csrf_token")
        or (request.get_json(silent=True) or {}).get("csrf_token")
        or ""
    )
    return hmac.compare_digest(expected, str(supplied))


def csrf_protect():
    """Verify CSRF on state-changing routes (exempting JSON API tests only when flagged in config)."""
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        if not verify_csrf_token():
            if request.path.startswith("/api/"):
                return jsonify({"error": {"code": "CSRF_INVALID", "message": "Invalid or missing CSRF token."}}), 403
            abort(403, description="Invalid or missing CSRF token. Please refresh the page and try again.")
    return None


def load_current_user() -> dict | None:
    user_id = session.get("user_id")
    if not user_id:
        return None
    with db_session() as conn:
        row = conn.execute(
            "SELECT id, name, email, student_id, role, ai_enabled, notify_finish, notify_weekly, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    if not row:
        session.clear()
        return None
    return dict(row)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            if request.path.startswith("/api/"):
                return jsonify({"error": {"code": "UNAUTHORIZED", "message": "Authentication required."}}), 401
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
