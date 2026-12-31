"""Comprehensive acceptance, concurrency, security, and end-to-end tests (AC-01 to AC-09)."""

from __future__ import annotations

import io
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config
from accessiscan.coordinator import calculate_score, run_checks_with_barrier
from accessiscan.db import init_db
from accessiscan.snapshot import build_snapshot
from accessiscan.validator import ValidationError, validate_html_upload, validate_url
from accessiscan.workers import ContrastWorker, WorkerResult, contrast_ratio, default_workers
from app import create_app


FIXTURES_DIR = ROOT / "fixtures"


def _extract_csrf(html_bytes: bytes) -> str:
    text = html_bytes.decode("utf-8", errors="ignore")
    marker = 'name="csrf-token" content="'
    idx = text.find(marker)
    if idx != -1:
        end = text.find('"', idx + len(marker))
        return text[idx + len(marker):end]
    marker2 = 'name="csrf_token" value="'
    idx2 = text.find(marker2)
    if idx2 != -1:
        end = text.find('"', idx2 + len(marker2))
        return text[idx2 + len(marker2):end]
    return ""


class AccessiScanAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "test.db"
        self.app = create_app({
            "TESTING": True,
            "DB_PATH": self.db_path,
            "SKIP_DNS_FOR_TESTS": True,
        })
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmpdir.cleanup()

    def _register(self, name: str, email: str, password: str = "StrongPass123!"):
        r = self.client.get("/signup")
        token = _extract_csrf(r.data)
        return self.client.post(
            "/signup",
            data={
                "csrf_token": token,
                "name": name,
                "email": email,
                "password": password,
                "confirm_password": password,
            },
            follow_redirects=True,
        )

    def _logout(self):
        r = self.client.get("/dashboard")
        token = _extract_csrf(r.data)
        return self.client.post("/logout", data={"csrf_token": token}, follow_redirects=True)

    # ── AC-01 & AC-02 & AC-03: 6 categories, decorative alt="", contrast math ─
    def test_ac01_ac02_ac03_seeded_fixture(self):
        html = (FIXTURES_DIR / "seeded_defects.html").read_text(encoding="utf-8")
        snapshot = build_snapshot(html, "upload", "seeded_defects.html", "desktop")
        done, failed, timings, barrier_ms, _ = run_checks_with_barrier(snapshot, default_workers(), timeout=10)
        self.assertEqual(failed, {}, f"Unexpected worker errors: {failed}")
        all_issues = [i for wr in done.values() for i in wr.issues]
        categories_found = {i.category for i in all_issues}
        # AC-01: all 6 required categories reported
        for expected in ("alt-text", "forms", "contrast", "language", "headings", "names"):
            self.assertIn(expected, categories_found, f"Missing category {expected}")
        # AC-02: decorative alt="" image must NOT be reported
        self.assertFalse(
            any("divider.png" in i.snippet for i in all_issues),
            "Decorative image with alt=\"\" was wrongly flagged",
        )
        # AC-03: #777777 on #ffffff fails (4.48:1), #767676 passes (4.54:1)
        r_fail = contrast_ratio((0x77, 0x77, 0x77), (0xFF, 0xFF, 0xFF))
        r_pass = contrast_ratio((0x76, 0x76, 0x76), (0xFF, 0xFF, 0xFF))
        self.assertLess(r_fail, 4.5)
        self.assertGreaterEqual(r_pass, 4.5)
        contrast_issues = [i for i in all_issues if i.rule_id == "color-contrast"]
        self.assertTrue(any("low-contrast-fail" in i.selector for i in contrast_issues))
        self.assertFalse(any("contrast-pass" in i.selector for i in contrast_issues))
        # Gradient text flagged as needs_review, never guessed fail
        self.assertTrue(any(i.rule_id == "contrast-needs-review" and i.result_type == "needs_review" for i in all_issues))

    def test_clean_page_has_zero_violations(self):
        html = (FIXTURES_DIR / "clean_page.html").read_text(encoding="utf-8")
        snapshot = build_snapshot(html, "upload", "clean_page.html", "desktop")
        done, failed, _, _, _ = run_checks_with_barrier(snapshot, default_workers(), timeout=10)
        self.assertEqual(failed, {})
        all_issues = [i for wr in done.values() for i in wr.issues]
        self.assertEqual(all_issues, [], f"Clean page unexpectedly reported issues: {all_issues}")

    # ── AC-04 & AC-05: Hanging worker timeout + barrier synchronization ───────
    def test_ac04_ac05_barrier_timeout_and_exception(self):
        class HangingWorker:
            name = "hanging"
            def run(self, snapshot):
                time.sleep(2.5)
                return WorkerResult(self.name, [], {})

        class CrashingWorker:
            name = "crashing"
            def run(self, snapshot):
                raise RuntimeError("boom")

        class NormalWorker:
            name = "normal"
            def run(self, snapshot):
                time.sleep(0.15)
                return WorkerResult(self.name, [], {"html-has-lang": ("passed", 0)})

        snapshot = build_snapshot("<html lang='en'><title>T</title></html>", "upload", "t.html", "desktop")
        t0 = time.perf_counter()
        done, failed, timings, barrier_ms, _ = run_checks_with_barrier(
            snapshot,
            [NormalWorker(), CrashingWorker(), HangingWorker()],
            timeout=0.5,
        )
        elapsed = time.perf_counter() - t0
        self.assertIn("normal", done)
        self.assertIn("crashing", failed)
        self.assertIn("hanging", failed)
        self.assertEqual(failed["hanging"], "timeout")
        self.assertGreaterEqual(elapsed, 0.45, "Barrier released before timeout!")
        self.assertLess(elapsed, 1.5, "Barrier hung past timeout!")

    # ── AC-06: SSRF blocked address tests ─────────────────────────────────────
    def test_ac06_ssrf_blocked_addresses(self):
        blocked = [
            "http://localhost/admin",
            "http://127.0.0.1:8080/",
            "http://10.0.0.5/",
            "http://192.168.1.1/",
            "http://172.16.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "http://metadata.google.internal/",
            "file:///etc/passwd",
            "ftp://example.com/",
            "http://user:pass@example.com/",
        ]
        for url in blocked:
            with self.subTest(url=url):
                with self.assertRaises(ValidationError):
                    validate_url(url, resolve_dns=False)

    def test_html_upload_validation(self):
        with self.assertRaises(ValidationError):
            validate_html_upload("malware.exe", b"<html></html>")
        with self.assertRaises(ValidationError):
            validate_html_upload("fake.html", b"\x00\x01binary\x00data")
        with self.assertRaises(ValidationError):
            validate_html_upload("notes.html", b"Just plain text without markup")
        name, text = validate_html_upload("page.html", b"<!doctype html><html><body>hi</body></html>")
        self.assertEqual(name, "page.html")
        self.assertIn("<html>", text)

    # ── Scoring formula (SRS Section 4.7) ─────────────────────────────────────
    def test_scoring_formula(self):
        # 10 (critical) + 7 (serious) failed = 17; 83 passed -> score 83
        outcomes = {
            "image-alt": ("failed", 4),      # critical = 10
            "color-contrast": ("failed", 2), # serious = 7
        }
        # Mock rule weights test directly
        score = calculate_score({
            "image-alt": ("failed", 2),        # 10
            "label": ("passed", 0),            # 10
            "button-name": ("passed", 0),      # 10
            "heading-order": ("best_practice", 3), # ignored!
            "suspicious-alt-text": ("needs_review", 1), # ignored!
        })
        self.assertEqual(score, round(100 * 20 / 30))

    # ── AC-07, AC-08, AC-09: Full end-to-end flow (screen → backend → DB) ─────
    def test_ac07_ac08_ac09_end_to_end_and_auth_isolation(self):
        # Register User A
        resp = self._register("Alishba Test", "alishba@example.edu", "SecurePass123!")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Dashboard", resp.data)

        # Upload fixture #1 (with defects)
        new_page = self.client.get("/audits/new")
        token = _extract_csrf(new_page.data)
        html_bytes = (FIXTURES_DIR / "seeded_defects.html").read_bytes()
        r = self.client.post(
            "/audits/new",
            data={
                "csrf_token": token,
                "mode": "upload",
                "project_name": "uni-portal",
                "viewport": "desktop",
                "html_file": (io.BytesIO(html_bytes), "seeded_defects.html"),
            },
            follow_redirects=False,
        )
        self.assertEqual(r.status_code, 302)
        audit_id = int(r.headers["Location"].split("/")[2])

        # Wait briefly for background worker thread pool to finish
        for _ in range(40):
            st = self.client.get(f"/api/audits/{audit_id}").get_json()
            if st["audit"]["status"] in ("completed", "completed_partial"):
                break
            time.sleep(0.1)
        self.assertEqual(st["audit"]["status"], "completed")
        self.assertIsNotNone(st["audit"]["score"])
        self.assertEqual(len(st["checks"]), 6)

        # Check results & detailed report screens render
        res_html = self.client.get(f"/audits/{audit_id}")
        self.assertEqual(res_html.status_code, 200)
        self.assertIn(b"manual testing", res_html.data.lower())
        rep_html = self.client.get(f"/audits/{audit_id}/report")
        self.assertEqual(rep_html.status_code, 200)
        self.assertIn(b"Template explanation (no AI)", rep_html.data)

        # Toggle review status & verify persisted in DB
        issues = self.client.get(f"/api/audits/{audit_id}/issues").get_json()["issues"]
        self.assertGreater(len(issues), 0)
        first_id = issues[0]["id"]
        csrf = _extract_csrf(rep_html.data)
        rev = self.client.post(f"/api/issues/{first_id}/review", headers={"X-CSRF-Token": csrf})
        self.assertEqual(rev.status_code, 200)
        self.assertTrue(rev.get_json()["reviewed"])

        # Export CSV and JSON
        self.assertEqual(self.client.get(f"/audits/{audit_id}/export.json").status_code, 200)
        self.assertEqual(self.client.get(f"/audits/{audit_id}/export.csv").status_code, 200)

        # AC-08: Fix one seeded defect (remove unnamed button) and re-audit
        fixed_html = html_bytes.decode("utf-8").replace('<button class="icon-close"></button>', "")
        r2 = self.client.post(
            "/audits/new",
            data={
                "csrf_token": csrf,
                "mode": "upload",
                "project_name": "uni-portal",
                "viewport": "desktop",
                "html_file": (io.BytesIO(fixed_html.encode("utf-8")), "seeded_fixed.html"),
            },
            follow_redirects=False,
        )
        audit_id_2 = int(r2.headers["Location"].split("/")[2])
        for _ in range(40):
            st2 = self.client.get(f"/api/audits/{audit_id_2}").get_json()
            if st2["audit"]["status"] in ("completed", "completed_partial"):
                break
            time.sleep(0.1)
        ws_id = st2["audit"]["website_id"]
        trend = self.client.get(f"/websites/{ws_id}/trend")
        self.assertEqual(trend.status_code, 200)
        self.assertIn(b"button-name", trend.data)
        self.assertIn(b"Fixed (1)", trend.data)

        # AC-09: User B cannot view User A's audit or trend -> 404
        self._logout()
        self._register("Other User", "other@example.edu", "AnotherPass123!")
        self.assertEqual(self.client.get(f"/audits/{audit_id}").status_code, 404)
        self.assertEqual(self.client.get(f"/api/audits/{audit_id}").status_code, 404)
        self.assertEqual(self.client.get(f"/websites/{ws_id}/trend").status_code, 404)

    def test_login_lockout_after_5_failures(self):
        self._register("Lock User", "lock@example.edu", "CorrectPass123!")
        self._logout()
        r = self.client.get("/login")
        csrf = _extract_csrf(r.data)
        for _ in range(5):
            resp = self.client.post("/login", data={"csrf_token": csrf, "email": "lock@example.edu", "password": "wrong"})
            self.assertIn(b"Invalid email or password", resp.data)
        locked = self.client.post("/login", data={"csrf_token": csrf, "email": "lock@example.edu", "password": "CorrectPass123!"})
        self.assertIn(b"Too many failed attempts", locked.data)

    def test_supabase_schema_and_qmark_converter(self):
        from accessiscan.db import _qmark_to_pyformat
        self.assertEqual(
            _qmark_to_pyformat("SELECT * FROM users WHERE email = ? AND note = 'why?' AND pct LIKE '100%'"),
            "SELECT * FROM users WHERE email = %s AND note = 'why?' AND pct LIKE '100%'",
        )
        self.assertEqual(
            _qmark_to_pyformat("SELECT * FROM audits WHERE a = ? AND b LIKE ?"),
            "SELECT * FROM audits WHERE a = %s AND b LIKE %s",
        )
        schema_sql = (ROOT / "supabase" / "schema.sql").read_text(encoding="utf-8")
        for tbl in (
            "users", "login_attempts", "websites", "audits",
            "check_runs", "rule_results", "issues",
            "ai_recommendations", "password_resets",
        ):
            self.assertIn(f"CREATE TABLE IF NOT EXISTS public.{tbl}", schema_sql)
            self.assertIn(f"ALTER TABLE public.{tbl} ENABLE ROW LEVEL SECURITY;", schema_sql)
        self.assertIn("deny_anon_", schema_sql)
        self.assertIn("service_role_all_", schema_sql)

    def test_health_endpoint_never_leaks_secrets(self):
        resp = self.client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        body = resp.get_data(as_text=True)
        data = resp.get_json()
        self.assertTrue(data["database"]["connected"])
        self.assertNotIn("password", body.lower())
        if config.SUPABASE_KEY:
            self.assertNotIn(config.SUPABASE_KEY, body)
        if config.DATABASE_URL:
            self.assertNotIn(config.DATABASE_URL, body)


if __name__ == "__main__":
    unittest.main(verbosity=2)
