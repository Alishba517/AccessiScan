"""Supabase project configuration & safe connectivity check (never exposes secret keys)."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

import requests

import config


def classify_supabase_key(key: str) -> str:
    """Classify a Supabase key type without returning or logging its value."""
    if not key:
        return "missing"
    if key.startswith("sb_publishable_"):
        return "publishable"
    if key.startswith("sb_secret_"):
        return "secret"
    if key.startswith("eyJ"):
        return "jwt"
    return "configured"


def supabase_status() -> dict[str, Any]:
    """Check Supabase REST endpoint reachability using env vars only (no secret exposure)."""
    url = config.SUPABASE_URL.rstrip("/")
    parsed = urlparse(url) if url else None
    host = parsed.hostname if parsed else None
    key_type = classify_supabase_key(config.SUPABASE_KEY)
    has_secret = bool(config.SUPABASE_SECRET_KEY)

    status: dict[str, Any] = {
        "configured": bool(url and config.SUPABASE_KEY),
        "project_host": host,
        "key_type": key_type,
        "server_secret_configured": has_secret,
        "database_url_configured": bool(config.DATABASE_URL),
        "reachable": False,
        "rls_blocks_anon_users_table": None,
    }

    if not url or not config.SUPABASE_KEY:
        return status

    try:
        resp = requests.get(
            f"{url}/rest/v1/users?select=id&limit=1",
            headers={
                "apikey": config.SUPABASE_KEY,
                "Authorization": f"Bearer {config.SUPABASE_KEY}",
            },
            timeout=5,
        )
        # Any HTTP response proves the Supabase API gateway is reachable.
        status["reachable"] = True
        status["rest_status_code"] = resp.status_code
        # With RLS enabled and anon denied, we expect 401/403 (or 404 if schema not applied yet).
        if resp.status_code in (401, 403):
            status["rls_blocks_anon_users_table"] = True
        elif resp.status_code == 200:
            # Empty list can also occur when RLS returns zero rows to anon
            body = resp.json()
            status["rls_blocks_anon_users_table"] = isinstance(body, list) and len(body) == 0
        elif resp.status_code == 404:
            status["schema_note"] = "public.users table not created yet — run supabase/schema.sql in Supabase SQL Editor."
    except requests.RequestException as exc:
        status["error"] = exc.__class__.__name__

    return status
