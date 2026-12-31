"""Application configuration and SRS constants loaded from environment / .env."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent

# Load environment variables from AccessiScan/.env (never hardcoded, never committed)
load_dotenv(BASE_DIR / ".env", override=False)

# Detect Vercel serverless runtime (read-only project dir; only /tmp is writable)
IS_VERCEL = bool(os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"))

_default_data_dir = Path("/tmp/accessiscan") if IS_VERCEL else (BASE_DIR / "instance")
DATA_DIR = Path(os.environ.get("ACCESSISCAN_DATA_DIR", _default_data_dir))
DB_PATH = Path(os.environ.get("ACCESSISCAN_DB_PATH", DATA_DIR / "accessiscan.db"))
UPLOAD_DIR = DATA_DIR / "uploads"

# Supabase & PostgreSQL configuration (env vars only — never hardcode secrets)
SUPABASE_URL = os.environ.get("SUPABASE_URL", "").strip()
SUPABASE_KEY = os.environ.get("SUPABASE_KEY", "").strip()
SUPABASE_SECRET_KEY = (
    os.environ.get("SUPABASE_SECRET_KEY", "").strip()
    or os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "").strip()
)
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()

_requested_backend = os.environ.get("DB_BACKEND", "").strip().lower()
if _requested_backend in ("postgres", "postgresql", "supabase"):
    DB_BACKEND = "postgres"
elif _requested_backend == "sqlite":
    DB_BACKEND = "sqlite"
else:
    DB_BACKEND = "postgres" if DATABASE_URL else "sqlite"

# Security & Sessions (FR-01 to FR-04)
SECRET_KEY = os.environ.get("ACCESSISCAN_SECRET_KEY") or secrets.token_hex(32)
_secure_env = os.environ.get("SESSION_COOKIE_SECURE", "").strip().lower()
SESSION_COOKIE_SECURE = (_secure_env in ("1", "true", "yes")) if _secure_env else IS_VERCEL
SESSION_LIFETIME_HOURS = 24
MIN_PASSWORD_LENGTH = 10
LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW_MINUTES = 15

# Submission limits (FR-10 to FR-19)
MAX_URL_LENGTH = 2048
MAX_REDIRECTS = 5
FETCH_TIMEOUT_SECONDS = 30
MAX_PAGE_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_UPLOAD_SIZE_BYTES = 2 * 1024 * 1024  # 2 MB
MAX_AUDITS_PER_HOUR = 10
MAX_RUNNING_AUDITS_PER_USER = 1
MAX_SNIPPET_LENGTH = 1000

# Concurrency (CR-01 to CR-06)
MAX_CONCURRENT_AUDITS = 2
WORKER_BARRIER_TIMEOUT_SECONDS = float(os.environ.get("ACCESSISCAN_WORKER_TIMEOUT", "60"))

# Versioning (FR-42, FR-52)
ENGINE_VERSION = "accessiscan-heuristic-1.0.0"
SCORER_VERSION = "srs-1.0"

# Viewports (FR-18)
VIEWPORTS = {
    "desktop": {"label": "Desktop (1366×768)", "width": 1366, "height": 768},
    "mobile": {"label": "Mobile (390×844)", "width": 390, "height": 844},
}

# Impact weights (SRS Section 4.7)
IMPACT_WEIGHTS = {
    "critical": 10,
    "serious": 7,
    "moderate": 3,
    "minor": 1,
}

# Fixed rule weight & metadata table (used for both passed and failed rules)
RULE_WEIGHTS: dict[str, dict[str, str | int]] = {
    # Images (FR-21)
    "image-alt": {"category": "alt-text", "impact": "critical", "wcag": "1.1.1", "level": "A"},
    "input-image-alt": {"category": "alt-text", "impact": "critical", "wcag": "1.1.1", "level": "A"},
    "role-img-alt": {"category": "alt-text", "impact": "serious", "wcag": "1.1.1", "level": "A"},
    "svg-img-alt": {"category": "alt-text", "impact": "serious", "wcag": "1.1.1", "level": "A"},
    "suspicious-alt-text": {"category": "alt-text", "impact": "moderate", "wcag": "1.1.1", "level": "A"},
    # Forms (FR-22)
    "label": {"category": "forms", "impact": "critical", "wcag": "4.1.2", "level": "A"},
    "select-name": {"category": "forms", "impact": "critical", "wcag": "4.1.2", "level": "A"},
    "placeholder-as-label": {"category": "forms", "impact": "moderate", "wcag": "1.3.1", "level": "A"},
    # Contrast (FR-23)
    "color-contrast": {"category": "contrast", "impact": "serious", "wcag": "1.4.3", "level": "AA"},
    "contrast-needs-review": {"category": "contrast", "impact": "serious", "wcag": "1.4.3", "level": "AA"},
    # Language & Title (FR-24, FR-27)
    "html-has-lang": {"category": "language", "impact": "serious", "wcag": "3.1.1", "level": "A"},
    "html-lang-valid": {"category": "language", "impact": "serious", "wcag": "3.1.1", "level": "A"},
    "document-title": {"category": "language", "impact": "serious", "wcag": "2.4.2", "level": "A"},
    # Headings (FR-25 - best practice)
    "heading-order": {"category": "headings", "impact": "moderate", "wcag": "1.3.1", "level": "Best Practice"},
    "page-has-heading-one": {"category": "headings", "impact": "moderate", "wcag": "1.3.1", "level": "Best Practice"},
    "empty-heading": {"category": "headings", "impact": "minor", "wcag": "1.3.1", "level": "Best Practice"},
    # Buttons & Links / Names (FR-26, FR-27)
    "button-name": {"category": "names", "impact": "critical", "wcag": "4.1.2", "level": "A"},
    "input-button-name": {"category": "names", "impact": "critical", "wcag": "4.1.2", "level": "A"},
    "link-name": {"category": "names", "impact": "serious", "wcag": "4.1.2", "level": "A"},
    "meta-viewport": {"category": "names", "impact": "critical", "wcag": "1.4.4", "level": "AA"},
    "duplicate-id-aria": {"category": "names", "impact": "critical", "wcag": "4.1.2", "level": "A"},
}

CATEGORY_META = [
    {"key": "alt-text", "worker": "image", "label": "Images without alt text", "short": "Alt text", "wcag": "1.1.1"},
    {"key": "forms", "worker": "form", "label": "Missing form labels", "short": "Form labels", "wcag": "4.1.2 / 1.3.1"},
    {"key": "contrast", "worker": "contrast", "label": "Low color contrast", "short": "Contrast", "wcag": "1.4.3"},
    {"key": "language", "worker": "language", "label": "Missing document language", "short": "Language", "wcag": "3.1.1 / 2.4.2"},
    {"key": "headings", "worker": "heading", "label": "Heading hierarchy", "short": "Headings", "wcag": "Best practice"},
    {"key": "names", "worker": "name", "label": "Unnamed buttons & links", "short": "Names", "wcag": "4.1.2"},
]

MANUAL_CHECKLIST_ITEMS = [
    {"id": "keyboard", "label": "Keyboard operation", "detail": "All interactive controls can be reached and operated using only Tab, Shift+Tab, Enter, Space, and Arrow keys."},
    {"id": "focus", "label": "Focus visibility", "detail": "The keyboard focus indicator is clearly visible on every interactive element without being obscured."},
    {"id": "screen_reader", "label": "Screen reader announcement", "detail": "Tested with NVDA, VoiceOver, or Narrator to verify meaningful names, roles, states, and reading order."},
    {"id": "zoom", "label": "Zoom to 200%", "detail": "Page remains readable and functional at 200% browser zoom and 320px width with no clipped content."},
    {"id": "captions", "label": "Captions & media alternatives", "detail": "Pre-recorded video has accurate captions and audio-only content provides a transcript."},
    {"id": "errors", "label": "Form error messages", "detail": "Validation errors clearly identify the field, explain the problem, and suggest how to fix it."},
]
