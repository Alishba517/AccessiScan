"""URL, SSRF (FR-10 to FR-13), and HTML upload validation (FR-14)."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlparse, urlunparse

import config


class ValidationError(Exception):
    """Structured validation error matching SRS Section 7.2 error codes."""

    def __init__(self, code: str, message: str, status_code: int = 400, suggested_action: str = ""):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.suggested_action = suggested_action


# Explicit cloud metadata & special IPv4/IPv6 blocks (FR-11)
BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),  # Includes 169.254.169.254 metadata
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
]

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
}


def is_ip_blocked(ip_str: str) -> bool:
    """Return True if an IP address is private, loopback, link-local, multicast, or reserved."""
    try:
        ip = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return True
    # Handle IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    return any(ip in net for net in BLOCKED_NETWORKS)


def normalise_url(raw_url: str) -> str:
    """Lowercase scheme and host, remove fragment, trim whitespace (SRS Section 4.6)."""
    parsed = urlparse(raw_url.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parsed.port
    default_port = 80 if scheme == "http" else 443
    netloc = f"{host}:{port}" if port and port != default_port else host
    path = parsed.path or "/"
    return urlunparse((scheme, netloc, path, parsed.params, parsed.query, ""))


@dataclass
class ValidatedUrl:
    original: str
    normalised: str
    host: str
    resolved_ips: list[str]


def validate_url(raw_url: str, resolve_dns: bool = True) -> ValidatedUrl:
    """Validate URL syntax, scheme, length, and SSRF protection (FR-10, FR-11)."""
    if not raw_url or not isinstance(raw_url, str):
        raise ValidationError("INVALID_URL", "Please enter a website URL.", 400, "Enter an http:// or https:// URL.")

    url = raw_url.strip()
    if len(url) > config.MAX_URL_LENGTH:
        raise ValidationError(
            "INVALID_URL",
            f"URL exceeds the maximum length of {config.MAX_URL_LENGTH} characters.",
            400,
            "Shorten the URL and try again.",
        )

    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValidationError(
            "INVALID_URL",
            "Only http:// and https:// URLs are supported.",
            400,
            "Include http:// or https:// at the start of the URL.",
        )

    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValidationError("INVALID_URL", "The URL is missing a valid hostname.", 400, "Check the URL format.")

    if parsed.username or parsed.password:
        raise ValidationError(
            "INVALID_URL",
            "URLs with embedded credentials are not allowed.",
            400,
            "Remove username/password from the URL.",
        )

    if host in BLOCKED_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
        raise ValidationError(
            "BLOCKED_ADDRESS",
            "This address points to an internal or restricted host and cannot be audited.",
            422,
            "Submit a public http:// or https:// URL, or upload the HTML file instead.",
        )

    # Check literal IP first (works even when DNS is skipped in unit tests)
    try:
        literal_ip = ipaddress.ip_address(host.strip("[]"))
        if is_ip_blocked(str(literal_ip)):
            raise ValidationError(
                "BLOCKED_ADDRESS",
                "Private, loopback, link-local, and cloud metadata IP addresses are blocked.",
                422,
                "Submit a public website URL or upload an HTML file.",
            )
        return ValidatedUrl(url, normalise_url(url), host, [str(literal_ip)])
    except ValueError:
        pass

    resolved_ips: list[str] = []
    if resolve_dns:
        port = parsed.port or (80 if scheme == "http" else 443)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ValidationError(
                "DNS_FAILED",
                f"Could not resolve hostname '{host}'.",
                422,
                "Check the spelling of the domain or try again later.",
            ) from exc

        seen = set()
        for info in infos:
            ip_str = info[4][0]
            if ip_str in seen:
                continue
            seen.add(ip_str)
            if is_ip_blocked(ip_str):
                raise ValidationError(
                    "BLOCKED_ADDRESS",
                    f"Hostname '{host}' resolves to a blocked internal IP address.",
                    422,
                    "Only publicly routable websites can be audited.",
                )
            resolved_ips.append(ip_str)

        if not resolved_ips:
            raise ValidationError("DNS_FAILED", f"No IP addresses found for '{host}'.", 422)

    return ValidatedUrl(url, normalise_url(url), host, resolved_ips)


def validate_html_upload(filename: str, raw_bytes: bytes) -> tuple[str, str]:
    """Validate uploaded .html/.htm file (UTF-8, <= 2 MB, content check) (FR-14)."""
    if not filename:
        raise ValidationError("INVALID_FILE", "Please choose an HTML file to upload.", 400)

    clean_name = filename.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].strip()
    lower = clean_name.lower()
    if not (lower.endswith(".html") or lower.endswith(".htm")):
        raise ValidationError(
            "NOT_HTML",
            "Only .html and .htm files are supported.",
            400,
            "Export or save the page as an .html file and try again.",
        )

    if len(raw_bytes) == 0:
        raise ValidationError("INVALID_FILE", "The uploaded file is empty.", 400)

    if len(raw_bytes) > config.MAX_UPLOAD_SIZE_BYTES:
        raise ValidationError(
            "TOO_LARGE",
            "Uploaded file exceeds the 2 MB limit.",
            413,
            "Upload a smaller HTML file (2 MB maximum).",
        )

    if b"\x00" in raw_bytes[:2048]:
        raise ValidationError(
            "NOT_HTML",
            "This file appears to be binary rather than UTF-8 HTML.",
            400,
            "Upload a valid UTF-8 encoded HTML file.",
        )

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValidationError(
            "NOT_HTML",
            "Uploaded HTML files must be UTF-8 encoded.",
            400,
            "Save the file with UTF-8 encoding and upload again.",
        ) from exc

    # Verify HTML content markers (not just extension)
    sample = text[:8192].lower()
    if not re.search(r"<!doctype\s+html|<html|<head|<body|<div|<main|<p|<h1|<form|<img", sample):
        raise ValidationError(
            "NOT_HTML",
            "The file content does not look like valid HTML markup.",
            400,
            "Check that the file contains HTML elements and try again.",
        )

    return clean_name, text


def sanitise_project_name(raw_name: str, fallback_filename: str) -> str:
    name = (raw_name or "").strip()
    if not name:
        name = re.sub(r"\.(html?|HTML?)$", "", fallback_filename)
    name = re.sub(r"[^\w\-. ]+", "", name).strip()[:100]
    return name or "uploaded-page"
