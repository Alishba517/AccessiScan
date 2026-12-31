"""SSRF-safe HTTP fetcher respecting FR-10 to FR-13 (redirect validation, timeout, size cap)."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup

import config
from accessiscan.validator import ValidationError, validate_url

USER_AGENT = "AccessiScan/1.0 (+WCAG 2.2 AA Accessibility Auditor; no-bypass)"


@dataclass
class FetchResult:
    final_url: str
    status_code: int
    html: str
    content_bytes: int
    external_css: list[str]
    warnings: list[str]


def _looks_like_bot_block(status_code: int, html: str) -> bool:
    if status_code in (403, 429, 503):
        lower = html[:6000].lower()
        markers = ("captcha", "cloudflare", "cf-browser-verification", "attention required", "just a moment", "verify you are human", "datadome", "perimeterx")
        if any(m in lower for m in markers):
            return True
    return False


def fetch_url_safely(raw_url: str, resolve_dns: bool = True) -> FetchResult:
    """Fetch a single HTML page safely, validating every redirect hop against SSRF rules."""
    current = validate_url(raw_url, resolve_dns=resolve_dns).original
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5"})

    resp = None
    for hop in range(config.MAX_REDIRECTS + 1):
        try:
            resp = session.get(
                current,
                allow_redirects=False,
                stream=True,
                timeout=config.FETCH_TIMEOUT_SECONDS,
            )
        except requests.exceptions.SSLError as exc:
            raise ValidationError(
                "TLS_ERROR",
                "Could not verify the website's TLS/HTTPS certificate.",
                422,
                "Check that the site has a valid SSL certificate, or upload its HTML file.",
            ) from exc
        except requests.exceptions.Timeout as exc:
            raise ValidationError(
                "TIMEOUT",
                f"The page took longer than {config.FETCH_TIMEOUT_SECONDS} seconds to respond.",
                504,
                "Retry the audit later or upload a saved HTML file.",
            ) from exc
        except requests.exceptions.ConnectionError as exc:
            raise ValidationError(
                "HTTP_ERROR",
                "Could not connect to the target server.",
                502,
                "Verify the URL is reachable publicly and try again.",
            ) from exc
        except requests.exceptions.RequestException as exc:
            raise ValidationError("HTTP_ERROR", f"Network error while fetching page: {exc}", 502) from exc

        if resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
            location = resp.headers.get("Location")
            resp.close()
            if not location:
                raise ValidationError("HTTP_ERROR", "Server returned a redirect without a Location header.", 502)
            if hop >= config.MAX_REDIRECTS:
                raise ValidationError(
                    "HTTP_ERROR",
                    f"Page exceeded the maximum of {config.MAX_REDIRECTS} redirects.",
                    422,
                    "Submit the final destination URL directly.",
                )
            next_url = urljoin(current, location)
            current = validate_url(next_url, resolve_dns=resolve_dns).original
            continue
        break

    assert resp is not None
    try:
        chunks: list[bytes] = []
        total = 0
        for chunk in resp.iter_content(chunk_size=65536):
            if not chunk:
                continue
            total += len(chunk)
            if total > config.MAX_PAGE_SIZE_BYTES:
                raise ValidationError(
                    "TOO_LARGE",
                    "The page exceeds the 10 MB size limit.",
                    413,
                    "Audit a smaller page or upload a simplified HTML snapshot.",
                )
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
        content_type = (resp.headers.get("Content-Type") or "").lower()
        encoding = resp.encoding or "utf-8"
        try:
            html = raw_bytes.decode(encoding, errors="replace")
        except LookupError:
            html = raw_bytes.decode("utf-8", errors="replace")

        if _looks_like_bot_block(resp.status_code, html):
            raise ValidationError(
                "BOT_BLOCKED",
                "This site appears to use a CAPTCHA or bot-protection challenge. AccessiScan does not bypass protection challenges.",
                422,
                "Save the rendered page from your browser as .html and use the Upload tab instead.",
            )

        if resp.status_code >= 400:
            raise ValidationError(
                "HTTP_ERROR",
                f"Target server returned HTTP {resp.status_code}.",
                422,
                "Make sure the page is publicly accessible without signing in.",
            )

        if content_type and "html" not in content_type and "xhtml" not in content_type:
            raise ValidationError(
                "NOT_HTML",
                f"Target URL returned '{content_type}' instead of an HTML page.",
                422,
                "Submit a URL that serves a web page (text/html).",
            )

        warnings: list[str] = []
        external_css: list[str] = []
        # Optionally fetch up to 3 same-host/safe linked stylesheets for better contrast checking
        soup = BeautifulSoup(html, "html.parser")
        for link in soup.find_all("link", rel=lambda v: v and "stylesheet" in [r.lower() for r in (v if isinstance(v, list) else [v])]):
            href = link.get("href")
            if not href or len(external_css) >= 3:
                continue
            css_url = urljoin(current, href)
            try:
                validate_url(css_url, resolve_dns=resolve_dns)
                css_resp = session.get(css_url, allow_redirects=False, timeout=5, stream=True)
                if css_resp.status_code == 200 and "css" in (css_resp.headers.get("Content-Type") or "css").lower():
                    buf = b""
                    for c in css_resp.iter_content(chunk_size=32768):
                        buf += c
                        if len(buf) > 512 * 1024:
                            break
                    external_css.append(buf.decode("utf-8", errors="replace"))
                css_resp.close()
            except Exception:
                # Never fail the audit because an external stylesheet couldn't be loaded
                continue

        if soup.find("iframe", src=True):
            warnings.append("Cross-origin iframes cannot be inspected directly and are listed as not tested.")

        return FetchResult(
            final_url=current,
            status_code=resp.status_code,
            html=html,
            content_bytes=total,
            external_css=external_css,
            warnings=warnings,
        )
    finally:
        resp.close()
        session.close()
