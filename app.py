"""AccessiScan — Flask web application & REST API (SRS v1.0, no AI)."""

from __future__ import annotations

import csv
import io
import json
import math
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

import config
from accessiscan.auth import (
    csrf_protect,
    get_csrf_token,
    hash_password,
    is_login_locked,
    load_current_user,
    login_required,
    record_login_attempt,
    validate_registration,
    verify_password,
)
from accessiscan.coordinator import job_manager
from accessiscan.db import check_db_health, db_session, init_db, utc_now_iso
from accessiscan.supabase_client import supabase_status
from accessiscan.templates_content import build_suggested_fix, get_rule_template
from accessiscan.validator import (
    ValidationError,
    sanitise_project_name,
    validate_html_upload,
    validate_url,
)


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(
        __name__,
        template_folder=str(config.BASE_DIR / "templates"),
        static_folder=str(config.BASE_DIR / "static"),
        static_url_path="/static",
    )
    app.config.update(
        SECRET_KEY=config.SECRET_KEY,
        MAX_CONTENT_LENGTH=config.MAX_UPLOAD_SIZE_BYTES + 256 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=config.SESSION_COOKIE_SECURE,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=config.SESSION_LIFETIME_HOURS),
        TESTING=False,
    )
    if test_config:
        app.config.update(test_config)
        if "DB_BACKEND" in test_config:
            config.DB_BACKEND = test_config["DB_BACKEND"]
        elif "DB_PATH" in test_config:
            config.DB_BACKEND = "sqlite"
        if "DB_PATH" in test_config:
            config.DB_PATH = test_config["DB_PATH"]
        if "WORKER_BARRIER_TIMEOUT_SECONDS" in test_config:
            config.WORKER_BARRIER_TIMEOUT_SECONDS = test_config["WORKER_BARRIER_TIMEOUT_SECONDS"]

    try:
        init_db(config.DB_PATH if config.DB_BACKEND == "sqlite" else None)
    except Exception as exc:
        if not config.IS_VERCEL:
            raise
        app.logger.error("Deferred DB init on Vercel cold start: %s", exc)

    # ── Request hooks & Security headers (NFR-04) ───────────────────────────
    @app.before_request
    def _before_request():
        g.user = load_current_user()
        if request.endpoint == "static":
            return None
        if not app.config.get("WTF_CSRF_DISABLED", False):
            resp = csrf_protect()
            if resp is not None:
                return resp
        return None

    @app.after_request
    def _after_request(response: Response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "script-src 'self'; "
            "img-src 'self' data:; "
            "frame-ancestors 'none';",
        )
        return response

    @app.context_processor
    def _inject_globals():
        return {
            "csrf_token": get_csrf_token,
            "current_user": g.get("user"),
            "category_meta": config.CATEGORY_META,
            "viewports": config.VIEWPORTS,
            "manual_checklist_items": config.MANUAL_CHECKLIST_ITEMS,
            "engine_version": config.ENGINE_VERSION,
            "scorer_version": config.SCORER_VERSION,
        }

    # ── Template filters ────────────────────────────────────────────────────
    @app.template_filter("fmt_date")
    def fmt_date(value: str | None) -> str:
        if not value:
            return "—"
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return dt.strftime("%d %b %Y")
        except ValueError:
            return value

    @app.template_filter("fmt_datetime")
    def fmt_datetime(value: str | None) -> str:
        if not value:
            return "—"
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return dt.strftime("%d %b %Y, %H:%M UTC")
        except ValueError:
            return value

    @app.template_filter("score_band")
    def score_band(score: int | None) -> str:
        if score is None:
            return "none"
        if score >= 85:
            return "good"
        if score >= 65:
            return "warn"
        return "poor"

    @app.template_filter("short_target")
    def short_target(url: str | None) -> str:
        if not url:
            return "—"
        if url.startswith("http://") or url.startswith("https://"):
            p = urlparse(url)
            out = p.netloc + (p.path if p.path and p.path != "/" else "")
            return out
        return url

    # ── Internal helpers ────────────────────────────────────────────────────
    def _error_json(code: str, message: str, status: int = 400, action: str = ""):
        payload: dict = {"error": {"code": code, "message": message}}
        if action:
            payload["error"]["suggested_action"] = action
        return jsonify(payload), status

    def _get_owned_audit(audit_id: int, user_id: int) -> dict:
        with db_session() as conn:
            row = conn.execute(
                """
                SELECT a.*, w.display_name AS website_name, w.target_key
                FROM audits a
                JOIN websites w ON w.id = a.website_id
                WHERE a.id = ? AND a.user_id = ?
                """,
                (audit_id, user_id),
            ).fetchone()
        if not row:
            abort(404)
        return dict(row)

    def _check_user_quota(user_id: int) -> None:
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with db_session() as conn:
            running = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM audits
                WHERE user_id = ? AND status IN ('queued', 'fetching', 'analyzing', 'aggregating')
                """,
                (user_id,),
            ).fetchone()["cnt"]
            if running >= config.MAX_RUNNING_AUDITS_PER_USER:
                raise ValidationError(
                    "AUDIT_RUNNING",
                    "You already have an audit in progress. Wait for it to finish or cancel it first.",
                    409,
                    "Open the running audit to monitor progress.",
                )
            hourly = conn.execute(
                "SELECT COUNT(*) AS cnt FROM audits WHERE user_id = ? AND created_at >= ?",
                (user_id, cutoff),
            ).fetchone()["cnt"]
            if hourly >= config.MAX_AUDITS_PER_HOUR:
                raise ValidationError(
                    "RATE_LIMITED",
                    f"Hourly limit reached ({config.MAX_AUDITS_PER_HOUR} audits per hour).",
                    429,
                    "Please wait a few minutes before starting another audit.",
                )

    def _create_audit_session(
        user_id: int,
        source_type: str,
        target_key: str,
        display_name: str,
        submitted_target: str,
        viewport: str,
        uploaded_html: str | None = None,
    ) -> int:
        now = utc_now_iso()
        with db_session() as conn:
            conn.execute(
                """
                INSERT INTO websites (user_id, target_key, display_name, source_type, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT (user_id, target_key, source_type) DO NOTHING
                """,
                (user_id, target_key, display_name, source_type, now),
            )
            website = conn.execute(
                "SELECT id FROM websites WHERE user_id = ? AND target_key = ? AND source_type = ?",
                (user_id, target_key, source_type),
            ).fetchone()
            audit_id = conn.insert_returning_id(
                """
                INSERT INTO audits (
                    website_id, user_id, source_type, submitted_target, viewport,
                    status, ai_status, engine_version, scorer_version, progress_pct, created_at
                )
                VALUES (?, ?, ?, ?, ?, 'queued', 'disabled', ?, ?, 5, ?)
                """,
                (website["id"], user_id, source_type, submitted_target, viewport, config.ENGINE_VERSION, config.SCORER_VERSION, now),
            )

        job_manager.enqueue(
            {
                "audit_id": audit_id,
                "source_type": source_type,
                "target": submitted_target,
                "viewport": viewport,
                "uploaded_html": uploaded_html,
                "resolve_dns": not app.config.get("SKIP_DNS_FOR_TESTS", False),
            }
        )
        return audit_id

    def _load_audit_details(audit_id: int, user_id: int) -> dict:
        audit = _get_owned_audit(audit_id, user_id)
        with db_session() as conn:
            checks = [dict(r) for r in conn.execute("SELECT * FROM check_runs WHERE audit_id = ? ORDER BY id", (audit_id,)).fetchall()]
            rule_results = [dict(r) for r in conn.execute("SELECT * FROM rule_results WHERE audit_id = ? ORDER BY id", (audit_id,)).fetchall()]
            raw_issues = [dict(r) for r in conn.execute("SELECT * FROM issues WHERE audit_id = ? ORDER BY id", (audit_id,)).fetchall()]

        impact_counts = {"critical": 0, "serious": 0, "moderate": 0, "minor": 0}
        type_counts = {"violation": 0, "needs_review": 0, "best_practice": 0}
        cat_counts: dict[str, dict] = {
            c["key"]: {
                "key": c["key"],
                "worker": c["worker"],
                "label": c["label"],
                "short": c["short"],
                "wcag": c["wcag"],
                "total": 0,
                "critical": 0,
                "serious": 0,
                "moderate": 0,
                "minor": 0,
                "violations": 0,
                "needs_review": 0,
                "best_practice": 0,
                "worker_status": "pending",
            }
            for c in config.CATEGORY_META
        }
        worker_status_map = {cr["worker"]: cr["status"] for cr in checks}
        for c in cat_counts.values():
            c["worker_status"] = worker_status_map.get(c["worker"], "pending")

        issues: list[dict] = []
        grouped: dict[str, dict] = {}
        for row in raw_issues:
            measured = json.loads(row["measured_json"] or "{}")
            tpl = get_rule_template(row["rule_id"])
            suggested = build_suggested_fix(row["rule_id"], row["snippet"], measured)
            item = {
                **row,
                "measured": measured,
                "title": tpl["title"],
                "why_it_matters": tpl["why_it_matters"],
                "affected_users": tpl["affected_users"],
                "guidance": tpl["guidance"],
                "reference_url": tpl["reference_url"],
                "suggested_fix": suggested,
            }
            issues.append(item)
            impact_counts[row["impact"]] = impact_counts.get(row["impact"], 0) + 1
            type_counts[row["result_type"]] = type_counts.get(row["result_type"], 0) + 1
            cat = cat_counts.get(row["category"])
            if cat:
                cat["total"] += 1
                cat[row["impact"]] += 1
                if row["result_type"] == "violation":
                    cat["violations"] += 1
                elif row["result_type"] == "needs_review":
                    cat["needs_review"] += 1
                else:
                    cat["best_practice"] += 1

            grp = grouped.setdefault(
                row["rule_id"],
                {
                    "rule_id": row["rule_id"],
                    "title": tpl["title"],
                    "category": row["category"],
                    "wcag_ref": row["wcag_ref"],
                    "wcag_level": row["wcag_level"],
                    "impact": row["impact"],
                    "result_type": row["result_type"],
                    "why_it_matters": tpl["why_it_matters"],
                    "affected_users": tpl["affected_users"],
                    "guidance": tpl["guidance"],
                    "reference_url": tpl["reference_url"],
                    "items": [],
                },
            )
            grp["items"].append(item)

        impact_order = {"critical": 0, "serious": 1, "moderate": 2, "minor": 3}
        grouped_list = sorted(grouped.values(), key=lambda g_: (impact_order.get(g_["impact"], 9), g_["rule_id"]))
        passed_categories = sum(
            1 for c in cat_counts.values() if c["worker_status"] == "completed" and c["violations"] == 0 and c["best_practice"] == 0
        )
        not_tested = json.loads(audit.get("not_tested_notes") or "[]")
        checklist = json.loads(audit.get("manual_checklist_json") or "{}")

        return {
            "audit": audit,
            "checks": checks,
            "rule_results": rule_results,
            "issues": issues,
            "grouped_rules": grouped_list,
            "impact_counts": impact_counts,
            "type_counts": type_counts,
            "categories": list(cat_counts.values()),
            "total_issues": len(issues),
            "passed_categories": passed_categories,
            "not_tested": not_tested,
            "manual_checklist": checklist,
        }

    # ── Error handlers ──────────────────────────────────────────────────────
    @app.errorhandler(404)
    def handle_404(_err):
        if request.path.startswith("/api/"):
            return _error_json("NOT_FOUND", "Resource not found.", 404)
        return render_template("error.html", code=404, title="Page not found", message="The page or audit you requested does not exist or you do not have access to it."), 404

    @app.errorhandler(413)
    def handle_413(_err):
        if request.path.startswith("/api/"):
            return _error_json("TOO_LARGE", "Uploaded file exceeds the 2 MB limit.", 413)
        flash("Uploaded file exceeds the 2 MB limit.", "error")
        return redirect(url_for("new_audit"))

    @app.errorhandler(403)
    def handle_403(err):
        if request.path.startswith("/api/"):
            return _error_json("FORBIDDEN", str(err.description or "Forbidden."), 403)
        return render_template("error.html", code=403, title="Request blocked", message=str(err.description or "Action not permitted.")), 403

    # ── Root & Auth pages (FR-01 to FR-04) ──────────────────────────────────
    @app.route("/")
    def index():
        if g.user:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user:
            return redirect(url_for("dashboard"))
        error = None
        email_val = ""
        if request.method == "POST":
            email_val = (request.form.get("email") or "").strip().lower()
            password = request.form.get("password") or ""
            ip_addr = request.remote_addr or "unknown"

            if not email_val or not password:
                error = "Please enter both your email and password."
            elif is_login_locked(email_val):
                error = f"Too many failed attempts. Please wait {config.LOGIN_WINDOW_MINUTES} minutes and try again."
            else:
                with db_session() as conn:
                    user = conn.execute("SELECT * FROM users WHERE LOWER(email) = LOWER(?)", (email_val,)).fetchone()
                if user and verify_password(user["password_hash"], password):
                    record_login_attempt(email_val, ip_addr, True)
                    session.clear()
                    session.permanent = True
                    session["user_id"] = user["id"]
                    get_csrf_token()
                    next_url = request.args.get("next") or ""
                    if next_url.startswith("/") and not next_url.startswith("//"):
                        return redirect(next_url)
                    return redirect(url_for("dashboard"))
                record_login_attempt(email_val, ip_addr, False)
                # FR-04: Do not reveal whether the email exists
                error = "Invalid email or password."

        return render_template("login.html", error=error, email_val=email_val)

    @app.route("/signup", methods=["GET", "POST"])
    def signup():
        if g.user:
            return redirect(url_for("dashboard"))
        errors: list[str] = []
        name_val = ""
        email_val = ""
        if request.method == "POST":
            name_val = (request.form.get("name") or "").strip()
            email_val = (request.form.get("email") or "").strip().lower()
            password = request.form.get("password") or ""
            confirm = request.form.get("confirm_password") or ""

            errors = validate_registration(name_val, email_val, password, confirm)
            if not errors:
                with db_session() as conn:
                    existing = conn.execute("SELECT id FROM users WHERE LOWER(email) = LOWER(?)", (email_val,)).fetchone()
                    if existing:
                        errors.append("An account with that email address already exists.")
                    else:
                        new_user_id = conn.insert_returning_id(
                            "INSERT INTO users (name, email, password_hash, ai_enabled, created_at) VALUES (?, ?, ?, 0, ?)",
                            (name_val, email_val, hash_password(password), utc_now_iso()),
                        )
                if not errors:
                    session.clear()
                    session.permanent = True
                    session["user_id"] = new_user_id
                    get_csrf_token()
                    flash("Welcome to AccessiScan. Start your first accessibility audit below.", "success")
                    return redirect(url_for("dashboard"))

        return render_template("signup.html", errors=errors, name_val=name_val, email_val=email_val)

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        flash("You have been logged out.", "info")
        return redirect(url_for("login"))

    # ── Feature 3: Dashboard (FR-49, FR-53) ─────────────────────────────────
    @app.route("/dashboard")
    @login_required
    def dashboard():
        user_id = g.user["id"]
        with db_session() as conn:
            websites_count = conn.execute("SELECT COUNT(*) AS c FROM websites WHERE user_id = ?", (user_id,)).fetchone()["c"]
            completed_audits = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT a.*, w.display_name AS website_name,
                           (SELECT COUNT(*) FROM issues i WHERE i.audit_id = a.id) AS issue_count
                    FROM audits a
                    JOIN websites w ON w.id = a.website_id
                    WHERE a.user_id = ? AND a.status IN ('completed', 'completed_partial')
                    ORDER BY a.created_at DESC, a.id DESC
                    """,
                    (user_id,),
                ).fetchall()
            ]
            recent_audits = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT a.*, w.display_name AS website_name,
                           (SELECT COUNT(*) FROM issues i WHERE i.audit_id = a.id) AS issue_count
                    FROM audits a
                    JOIN websites w ON w.id = a.website_id
                    WHERE a.user_id = ?
                    ORDER BY a.created_at DESC, a.id DESC
                    LIMIT 6
                    """,
                    (user_id,),
                ).fetchall()
            ]
            # Latest audit per website for open-issues breakdown
            latest_ids = [
                r["id"]
                for r in conn.execute(
                    """
                    SELECT MAX(id) AS id FROM audits
                    WHERE user_id = ? AND status IN ('completed', 'completed_partial')
                    GROUP BY website_id
                    """,
                    (user_id,),
                ).fetchall()
            ]
            impact_totals = {"critical": 0, "serious": 0, "moderate": 0, "minor": 0}
            cat_totals = {c["key"]: 0 for c in config.CATEGORY_META}
            latest_scores: list[int] = []
            if latest_ids:
                placeholders = ",".join("?" for _ in latest_ids)
                for r in conn.execute(
                    f"SELECT score FROM audits WHERE id IN ({placeholders}) AND score IS NOT NULL",
                    latest_ids,
                ).fetchall():
                    latest_scores.append(int(r["score"]))
                for r in conn.execute(
                    f"SELECT impact, COUNT(*) AS c FROM issues WHERE audit_id IN ({placeholders}) GROUP BY impact",
                    latest_ids,
                ).fetchall():
                    impact_totals[r["impact"]] = int(r["c"])
                for r in conn.execute(
                    f"SELECT category, COUNT(*) AS c FROM issues WHERE audit_id IN ({placeholders}) GROUP BY category",
                    latest_ids,
                ).fetchall():
                    if r["category"] in cat_totals:
                        cat_totals[r["category"]] = int(r["c"])

            # Improved websites count (latest score > previous same-viewport score)
            improved_count = 0
            ws_rows = conn.execute("SELECT id FROM websites WHERE user_id = ?", (user_id,)).fetchall()
            for ws in ws_rows:
                pair = conn.execute(
                    """
                    SELECT score, viewport FROM audits
                    WHERE website_id = ? AND status IN ('completed', 'completed_partial') AND score IS NOT NULL
                    ORDER BY created_at DESC, id DESC LIMIT 2
                    """,
                    (ws["id"],),
                ).fetchall()
                if len(pair) == 2 and pair[0]["viewport"] == pair[1]["viewport"] and pair[0]["score"] > pair[1]["score"]:
                    improved_count += 1

        avg_score = round(sum(latest_scores) / len(latest_scores)) if latest_scores else None
        total_open_issues = sum(impact_totals.values())

        # Recent 6 completed audit scores for trend bar chart (with accessible table alternative)
        chart_points = [
            {
                "label": (a["website_name"][:14] + "…") if len(a["website_name"]) > 15 else a["website_name"],
                "full_label": a["website_name"],
                "date": fmt_date(a["created_at"]),
                "score": a["score"] if a["score"] is not None else 0,
                "audit_id": a["id"],
            }
            for a in reversed(completed_audits[:6])
            if a["score"] is not None
        ]

        max_cat = max(cat_totals.values(), default=1) or 1
        cat_rows = [
            {
                "key": c["key"],
                "label": c["short"],
                "count": cat_totals[c["key"]],
                "pct": round((cat_totals[c["key"]] / max_cat) * 100),
            }
            for c in config.CATEGORY_META
        ]

        return render_template(
            "dashboard.html",
            active_nav="dashboard",
            websites_count=websites_count,
            avg_score=avg_score,
            total_open_issues=total_open_issues,
            improved_count=improved_count,
            impact_totals=impact_totals,
            cat_rows=cat_rows,
            chart_points=chart_points,
            recent_audits=recent_audits,
        )

    # ── Feature 2: New Audit submission & Progress (FR-10 to FR-20) ─────────
    @app.route("/audits/new", methods=["GET", "POST"])
    @login_required
    def new_audit():
        error = None
        active_tab = request.form.get("mode") or request.args.get("tab") or "url"
        url_val = request.form.get("url") or request.args.get("url") or ""
        project_val = request.form.get("project_name") or ""
        viewport_val = request.form.get("viewport") or "desktop"
        if viewport_val not in config.VIEWPORTS:
            viewport_val = "desktop"

        if request.method == "POST":
            try:
                _check_user_quota(g.user["id"])
                if active_tab == "upload":
                    file = request.files.get("html_file")
                    if not file or not file.filename:
                        raise ValidationError("INVALID_FILE", "Please select an .html or .htm file to upload.", 400)
                    raw_bytes = file.read()
                    clean_name, html_text = validate_html_upload(file.filename, raw_bytes)
                    project_name = sanitise_project_name(project_val, clean_name)
                    audit_id = _create_audit_session(
                        user_id=g.user["id"],
                        source_type="upload",
                        target_key=project_name.lower(),
                        display_name=project_name,
                        submitted_target=clean_name,
                        viewport=viewport_val,
                        uploaded_html=html_text,
                    )
                else:
                    validated = validate_url(url_val, resolve_dns=not app.config.get("SKIP_DNS_FOR_TESTS", False))
                    display = urlparse(validated.normalised).netloc or validated.normalised
                    audit_id = _create_audit_session(
                        user_id=g.user["id"],
                        source_type="url",
                        target_key=validated.normalised,
                        display_name=display,
                        submitted_target=validated.original,
                        viewport=viewport_val,
                    )
                return redirect(url_for("audit_progress", audit_id=audit_id))
            except ValidationError as exc:
                error = exc.message + (f" {exc.suggested_action}" if exc.suggested_action else "")

        return render_template(
            "new_audit.html",
            active_nav="new_audit",
            error=error,
            active_tab=active_tab,
            url_val=url_val,
            project_val=project_val,
            viewport_val=viewport_val,
        )

    @app.route("/audits/<int:audit_id>/progress")
    @login_required
    def audit_progress(audit_id: int):
        details = _load_audit_details(audit_id, g.user["id"])
        audit = details["audit"]
        if audit["status"] in ("completed", "completed_partial"):
            return redirect(url_for("audit_results", audit_id=audit_id))
        return render_template("progress.html", active_nav="new_audit", **details)

    @app.route("/audits/<int:audit_id>")
    @login_required
    def audit_results(audit_id: int):
        details = _load_audit_details(audit_id, g.user["id"])
        if details["audit"]["status"] in ("queued", "fetching", "analyzing", "aggregating"):
            return redirect(url_for("audit_progress", audit_id=audit_id))
        return render_template("results.html", active_nav="reports", **details)

    @app.route("/audits/<int:audit_id>/report")
    @login_required
    def audit_report(audit_id: int):
        details = _load_audit_details(audit_id, g.user["id"])
        if details["audit"]["status"] in ("queued", "fetching", "analyzing", "aggregating"):
            return redirect(url_for("audit_progress", audit_id=audit_id))
        return render_template("report.html", active_nav="reports", **details)

    @app.route("/audits/<int:audit_id>/export.<fmt>")
    @login_required
    def export_audit(audit_id: int, fmt: str):
        details = _load_audit_details(audit_id, g.user["id"])
        audit = details["audit"]
        if fmt == "json":
            payload = {
                "audit": {
                    "id": audit["id"],
                    "target": audit["final_url"] or audit["submitted_target"],
                    "source_type": audit["source_type"],
                    "viewport": audit["viewport"],
                    "status": audit["status"],
                    "automated_check_score": audit["score"],
                    "is_partial": bool(audit["is_partial"]),
                    "engine_version": audit["engine_version"],
                    "scorer_version": audit["scorer_version"],
                    "created_at": audit["created_at"],
                    "finished_at": audit["finished_at"],
                    "disclaimer": "Automated testing finds only part of accessibility barriers. Manual testing is still required.",
                },
                "worker_runs": details["checks"],
                "issues": [
                    {
                        "id": i["id"],
                        "rule_id": i["rule_id"],
                        "category": i["category"],
                        "wcag_ref": i["wcag_ref"],
                        "wcag_level": i["wcag_level"],
                        "impact": i["impact"],
                        "result_type": i["result_type"],
                        "selector": i["selector"],
                        "snippet": i["snippet"],
                        "measured": i["measured"],
                        "source": i["source"],
                        "fingerprint": i["fingerprint"],
                        "reviewed": bool(i["reviewed"]),
                        "explanation": i["why_it_matters"],
                        "suggested_fix": i["suggested_fix"],
                    }
                    for i in details["issues"]
                ],
            }
            return Response(
                json.dumps(payload, indent=2),
                mimetype="application/json",
                headers={"Content-Disposition": f'attachment; filename="accessiscan-audit-{audit_id}.json"'},
            )
        if fmt == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["Rule ID", "Category", "WCAG", "Level", "Impact", "Result Type", "Selector", "Snippet", "Reviewed", "Fingerprint"])
            for i in details["issues"]:
                writer.writerow([
                    i["rule_id"],
                    i["category"],
                    i["wcag_ref"],
                    i["wcag_level"],
                    i["impact"],
                    i["result_type"],
                    i["selector"],
                    i["snippet"],
                    "Yes" if i["reviewed"] else "No",
                    i["fingerprint"],
                ])
            return Response(
                buf.getvalue(),
                mimetype="text/csv; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="accessiscan-audit-{audit_id}.csv"'},
            )
        abort(404)

    @app.route("/reports")
    @login_required
    def reports_index():
        with db_session() as conn:
            latest = conn.execute(
                """
                SELECT id FROM audits
                WHERE user_id = ? AND status IN ('completed', 'completed_partial')
                ORDER BY created_at DESC, id DESC LIMIT 1
                """,
                (g.user["id"],),
            ).fetchone()
        if latest:
            return redirect(url_for("audit_report", audit_id=latest["id"]))
        return redirect(url_for("history"))

    # ── History & Comparison (FR-50 to FR-52) ───────────────────────────────
    @app.route("/history")
    @login_required
    def history():
        user_id = g.user["id"]
        q = (request.args.get("q") or "").strip()
        band = (request.args.get("score") or "all").strip()
        page = max(1, request.args.get("page", 1, type=int))
        per_page = 10

        where = ["a.user_id = ?"]
        params: list = [user_id]
        if q:
            where.append("(LOWER(a.submitted_target) LIKE LOWER(?) OR LOWER(w.display_name) LIKE LOWER(?) OR LOWER(CAST(a.created_at AS TEXT)) LIKE LOWER(?))")
            like = f"%{q}%"
            params.extend([like, like, like])
        if band == "good":
            where.append("a.score >= 85")
        elif band == "warn":
            where.append("a.score >= 65 AND a.score < 85")
        elif band == "poor":
            where.append("a.score < 65")

        where_sql = " AND ".join(where)
        with db_session() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) AS c FROM audits a JOIN websites w ON w.id = a.website_id WHERE {where_sql}",
                params,
            ).fetchone()["c"]
            total_pages = max(1, math.ceil(total / per_page))
            page = min(page, total_pages)
            offset = (page - 1) * per_page
            rows = [
                dict(r)
                for r in conn.execute(
                    f"""
                    SELECT a.*, w.display_name AS website_name, w.id AS ws_id,
                           (SELECT COUNT(*) FROM issues i WHERE i.audit_id = a.id) AS issue_count
                    FROM audits a
                    JOIN websites w ON w.id = a.website_id
                    WHERE {where_sql}
                    ORDER BY a.created_at DESC, a.id DESC
                    LIMIT ? OFFSET ?
                    """,
                    [*params, per_page, offset],
                ).fetchall()
            ]
        return render_template(
            "history.html",
            active_nav="history",
            audits=rows,
            q=q,
            band=band,
            page=page,
            total_pages=total_pages,
            total=total,
        )

    @app.route("/websites/<int:website_id>/trend")
    @login_required
    def website_trend(website_id: int):
        user_id = g.user["id"]
        with db_session() as conn:
            ws = conn.execute("SELECT * FROM websites WHERE id = ? AND user_id = ?", (website_id, user_id)).fetchone()
            if not ws:
                abort(404)
            audits = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT a.*, (SELECT COUNT(*) FROM issues i WHERE i.audit_id = a.id) AS issue_count
                    FROM audits a
                    WHERE a.website_id = ? AND a.user_id = ? AND a.status IN ('completed', 'completed_partial')
                    ORDER BY a.created_at DESC, a.id DESC
                    """,
                    (website_id, user_id),
                ).fetchall()
            ]

            new_issues: list[dict] = []
            fixed_issues: list[dict] = []
            remaining_issues: list[dict] = []
            version_warning = None
            viewport_warning = None
            base_audit = None
            latest_audit = audits[0] if audits else None

            if len(audits) >= 2:
                # FR-52: Prefer comparing audits with the same viewport
                same_vp = [a for a in audits[1:] if a["viewport"] == latest_audit["viewport"]]
                if same_vp:
                    base_audit = same_vp[0]
                else:
                    base_audit = audits[1]
                    viewport_warning = (
                        f"Comparing different viewports ({base_audit['viewport']} vs {latest_audit['viewport']}). "
                        "Results may differ due to responsive layouts."
                    )

                if base_audit["engine_version"] != latest_audit["engine_version"] or base_audit["scorer_version"] != latest_audit["scorer_version"]:
                    version_warning = "Engine or scorer versions differ between these audits; score changes may reflect rule updates."

                old_map = {
                    r["fingerprint"]: dict(r)
                    for r in conn.execute("SELECT * FROM issues WHERE audit_id = ?", (base_audit["id"],)).fetchall()
                }
                new_map = {
                    r["fingerprint"]: dict(r)
                    for r in conn.execute("SELECT * FROM issues WHERE audit_id = ?", (latest_audit["id"],)).fetchall()
                }
                for fp, row in new_map.items():
                    if fp in old_map:
                        remaining_issues.append(row)
                    else:
                        new_issues.append(row)
                for fp, row in old_map.items():
                    if fp not in new_map:
                        fixed_issues.append(row)

        return render_template(
            "compare.html",
            active_nav="history",
            website=dict(ws),
            audits=audits,
            latest_audit=latest_audit,
            base_audit=base_audit,
            new_issues=new_issues,
            fixed_issues=fixed_issues,
            remaining_issues=remaining_issues,
            version_warning=version_warning,
            viewport_warning=viewport_warning,
        )

    # ── Settings & Account (FR-08) ──────────────────────────────────────────
    @app.route("/settings", methods=["GET", "POST"])
    @login_required
    def settings():
        user_id = g.user["id"]
        action = request.form.get("action")
        if request.method == "POST":
            if action == "profile":
                name = (request.form.get("name") or "").strip()
                student_id = (request.form.get("student_id") or "").strip()[:40]
                if len(name) < 2:
                    flash("Full name must be at least 2 characters.", "error")
                else:
                    with db_session() as conn:
                        conn.execute("UPDATE users SET name = ?, student_id = ? WHERE id = ?", (name, student_id, user_id))
                    flash("Profile updated.", "success")
            elif action == "password":
                current_pw = request.form.get("current_password") or ""
                new_pw = request.form.get("new_password") or ""
                with db_session() as conn:
                    u = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user_id,)).fetchone()
                if not u or not verify_password(u["password_hash"], current_pw):
                    flash("Current password is incorrect.", "error")
                elif len(new_pw) < config.MIN_PASSWORD_LENGTH:
                    flash(f"New password must be at least {config.MIN_PASSWORD_LENGTH} characters long.", "error")
                else:
                    with db_session() as conn:
                        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new_pw), user_id))
                    flash("Password updated.", "success")
            elif action == "notifications":
                notify_finish = 1 if request.form.get("notify_finish") else 0
                notify_weekly = 1 if request.form.get("notify_weekly") else 0
                with db_session() as conn:
                    conn.execute(
                        "UPDATE users SET notify_finish = ?, notify_weekly = ? WHERE id = ?",
                        (notify_finish, notify_weekly, user_id),
                    )
                flash("Notification preferences saved.", "success")
            elif action == "delete_account":
                with db_session() as conn:
                    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
                session.clear()
                flash("Your account and all associated audit data have been permanently deleted.", "info")
                return redirect(url_for("login"))
            return redirect(url_for("settings"))

        return render_template("settings.html", active_nav="settings")

    # ── Health check (database + Supabase connectivity, zero secrets) ───────
    @app.route("/api/health", methods=["GET"])
    def api_health():
        db_info = check_db_health()
        sb_info = supabase_status()
        status_code = 200 if db_info.get("connected") else 503
        return jsonify({"database": db_info, "supabase": sb_info}), status_code

    # ── REST API (SRS Section 7.1) ──────────────────────────────────────────
    @app.route("/api/validate-url", methods=["POST"])
    @login_required
    def api_validate_url():
        data = request.get_json(silent=True) or {}
        try:
            validated = validate_url(data.get("url", ""), resolve_dns=not app.config.get("SKIP_DNS_FOR_TESTS", False))
            return jsonify({"valid": True, "normalised_url": validated.normalised, "host": validated.host})
        except ValidationError as exc:
            return _error_json(exc.code, exc.message, exc.status_code, exc.suggested_action)

    @app.route("/api/audits", methods=["GET", "POST"])
    @login_required
    def api_audits():
        user_id = g.user["id"]
        if request.method == "GET":
            page = max(1, request.args.get("page", 1, type=int))
            per_page = min(50, max(1, request.args.get("per_page", 20, type=int)))
            offset = (page - 1) * per_page
            with db_session() as conn:
                rows = [
                    dict(r)
                    for r in conn.execute(
                        """
                        SELECT a.*, w.display_name AS website_name,
                               (SELECT COUNT(*) FROM issues i WHERE i.audit_id = a.id) AS issue_count
                        FROM audits a
                        JOIN websites w ON w.id = a.website_id
                        WHERE a.user_id = ?
                        ORDER BY a.created_at DESC, a.id DESC
                        LIMIT ? OFFSET ?
                        """,
                        (user_id, per_page, offset),
                    ).fetchall()
                ]
            return jsonify({"audits": rows, "page": page, "per_page": per_page})

        # POST /api/audits (JSON URL or multipart upload)
        try:
            _check_user_quota(user_id)
            if request.content_type and "multipart/form-data" in request.content_type:
                file = request.files.get("file") or request.files.get("html_file")
                viewport = request.form.get("viewport", "desktop")
                if viewport not in config.VIEWPORTS:
                    viewport = "desktop"
                if not file or not file.filename:
                    raise ValidationError("INVALID_FILE", "Please attach an .html or .htm file.", 400)
                clean_name, html_text = validate_html_upload(file.filename, file.read())
                project_name = sanitise_project_name(request.form.get("project_name", ""), clean_name)
                audit_id = _create_audit_session(
                    user_id, "upload", project_name.lower(), project_name, clean_name, viewport, uploaded_html=html_text
                )
            else:
                body = request.get_json(silent=True) or {}
                viewport = body.get("viewport", "desktop")
                if viewport not in config.VIEWPORTS:
                    raise ValidationError("INVALID_VIEWPORT", "Viewport must be 'desktop' or 'mobile'.", 400)
                validated = validate_url(body.get("url", ""), resolve_dns=not app.config.get("SKIP_DNS_FOR_TESTS", False))
                display = urlparse(validated.normalised).netloc or validated.normalised
                audit_id = _create_audit_session(user_id, "url", validated.normalised, display, validated.original, viewport)
            return jsonify({"audit_id": audit_id, "status": "queued"}), 202
        except ValidationError as exc:
            return _error_json(exc.code, exc.message, exc.status_code, exc.suggested_action)

    @app.route("/api/audits/<int:audit_id>", methods=["GET", "DELETE"])
    @login_required
    def api_audit_detail(audit_id: int):
        user_id = g.user["id"]
        if request.method == "DELETE":
            _get_owned_audit(audit_id, user_id)
            job_manager.cancel(audit_id)
            with db_session() as conn:
                conn.execute("DELETE FROM audits WHERE id = ? AND user_id = ?", (audit_id, user_id))
            return "", 204

        details = _load_audit_details(audit_id, user_id)
        return jsonify({
            "audit": details["audit"],
            "checks": details["checks"],
            "impact_counts": details["impact_counts"],
            "type_counts": details["type_counts"],
            "total_issues": details["total_issues"],
            "categories": details["categories"],
        })

    @app.route("/api/audits/<int:audit_id>/cancel", methods=["POST"])
    @login_required
    def api_cancel_audit(audit_id: int):
        audit = _get_owned_audit(audit_id, g.user["id"])
        if audit["status"] in ("queued", "fetching", "analyzing", "aggregating"):
            job_manager.cancel(audit_id)
            with db_session() as conn:
                conn.execute(
                    "UPDATE audits SET status = 'cancelled', finished_at = ? WHERE id = ?",
                    (utc_now_iso(), audit_id),
                )
        return jsonify({"audit_id": audit_id, "status": "cancelled"})

    @app.route("/api/audits/<int:audit_id>/issues", methods=["GET"])
    @login_required
    def api_audit_issues(audit_id: int):
        details = _load_audit_details(audit_id, g.user["id"])
        impact = request.args.get("impact")
        category = request.args.get("category")
        result_type = request.args.get("result_type")
        items = details["issues"]
        if impact:
            items = [i for i in items if i["impact"] == impact]
        if category:
            items = [i for i in items if i["category"] == category]
        if result_type:
            items = [i for i in items if i["result_type"] == result_type]
        return jsonify({"issues": items, "total": len(items)})

    @app.route("/api/issues/<int:issue_id>/review", methods=["POST"])
    @login_required
    def api_toggle_review(issue_id: int):
        with db_session() as conn:
            row = conn.execute(
                """
                SELECT i.id, i.reviewed
                FROM issues i
                JOIN audits a ON a.id = i.audit_id
                WHERE i.id = ? AND a.user_id = ?
                """,
                (issue_id, g.user["id"]),
            ).fetchone()
            if not row:
                abort(404)
            new_state = 0 if row["reviewed"] else 1
            conn.execute(
                "UPDATE issues SET reviewed = ?, reviewed_at = ? WHERE id = ?",
                (new_state, utc_now_iso() if new_state else None, issue_id),
            )
        return jsonify({"issue_id": issue_id, "reviewed": bool(new_state)})

    @app.route("/api/audits/<int:audit_id>/checklist", methods=["POST"])
    @login_required
    def api_save_checklist(audit_id: int):
        audit = _get_owned_audit(audit_id, g.user["id"])
        body = request.get_json(silent=True) or {}
        valid_ids = {item["id"] for item in config.MANUAL_CHECKLIST_ITEMS}
        cleaned = {k: bool(v) for k, v in body.items() if k in valid_ids}
        with db_session() as conn:
            conn.execute(
                "UPDATE audits SET manual_checklist_json = ? WHERE id = ? AND user_id = ?",
                (json.dumps(cleaned), audit["id"], g.user["id"]),
            )
        return jsonify({"saved": True, "checklist": cleaned})

    @app.route("/api/websites/<int:website_id>/trend", methods=["GET"])
    @login_required
    def api_website_trend(website_id: int):
        user_id = g.user["id"]
        with db_session() as conn:
            ws = conn.execute("SELECT * FROM websites WHERE id = ? AND user_id = ?", (website_id, user_id)).fetchone()
            if not ws:
                abort(404)
            audits = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT id, score, viewport, status, engine_version, scorer_version, created_at
                    FROM audits WHERE website_id = ? AND user_id = ? AND status IN ('completed', 'completed_partial')
                    ORDER BY created_at DESC, id DESC
                    """,
                    (website_id, user_id),
                ).fetchall()
            ]
        return jsonify({"website": dict(ws), "audits": audits})

    @app.route("/api/account", methods=["DELETE"])
    @login_required
    def api_delete_account():
        with db_session() as conn:
            conn.execute("DELETE FROM users WHERE id = ?", (g.user["id"],))
        session.clear()
        return "", 204

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True, threaded=True)
