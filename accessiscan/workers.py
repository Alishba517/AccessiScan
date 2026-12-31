"""Six parallel accessibility worker modules implementing the common run(snapshot) interface (NFR-09)."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Protocol

import config
from accessiscan.snapshot import PageSnapshot, parse_css_color

SUSPICIOUS_ALT_RE = re.compile(
    r"^(image|img|photo|picture|pic|banner|icon|graphic|logo|screenshot|dsc_?\d+|untitled|\S+\.(jpg|jpeg|png|gif|webp|svg|bmp))$",
    re.IGNORECASE,
)
BCP47_RE = re.compile(r"^[a-zA-Z]{2,3}(-[a-zA-Z0-9]{2,8})*$")


def compute_fingerprint(rule_id: str, selector: str, snippet: str) -> str:
    """SRS Section 4.6: SHA-256 of rule ID + normalised selector + normalised snippet."""
    norm_sel = re.sub(r"\s+", " ", selector.strip().lower())
    norm_snip = re.sub(r"\s+", " ", snippet.strip().lower())
    payload = f"{rule_id}|{norm_sel}|{norm_snip}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def relative_luminance(r: int, g: int, b: int) -> float:
    """WCAG 2.2 relative luminance formula."""
    def channel(c: int) -> float:
        s = c / 255.0
        return s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4

    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def contrast_ratio(fg_rgb: tuple[int, int, int], bg_rgb: tuple[int, int, int]) -> float:
    """SRS FR-23 formula: (L1 + 0.05) / (L2 + 0.05), L1 lighter."""
    l1 = relative_luminance(*fg_rgb)
    l2 = relative_luminance(*bg_rgb)
    lighter, darker = (l1, l2) if l1 >= l2 else (l2, l1)
    return (lighter + 0.05) / (darker + 0.05)


def suggest_accessible_fg(fg_rgb: tuple[int, int, int], bg_rgb: tuple[int, int, int], threshold: float) -> tuple[str, float]:
    """Deterministically darken or lighten fg until it meets the contrast threshold (FR-40)."""
    bg_lum = relative_luminance(*bg_rgb)
    darken = bg_lum >= 0.18
    r, g, b = fg_rgb
    for step in range(1, 51):
        factor = 1.0 - (step / 50.0) if darken else (step / 50.0)
        if darken:
            cand = (max(0, round(r * factor)), max(0, round(g * factor)), max(0, round(b * factor)))
        else:
            cand = (
                min(255, round(r + (255 - r) * factor)),
                min(255, round(g + (255 - g) * factor)),
                min(255, round(b + (255 - b) * factor)),
            )
        ratio = contrast_ratio(cand, bg_rgb)
        if ratio >= threshold:
            return f"#{cand[0]:02x}{cand[1]:02x}{cand[2]:02x}", round(ratio, 2)
    fallback = (0, 0, 0) if darken else (255, 255, 255)
    return f"#{fallback[0]:02x}{fallback[1]:02x}{fallback[2]:02x}", round(contrast_ratio(fallback, bg_rgb), 2)


@dataclass
class IssueFinding:
    rule_id: str
    category: str
    wcag_ref: str
    wcag_level: str
    impact: str
    result_type: str  # violation | needs_review | best_practice
    selector: str
    snippet: str
    measured: dict = field(default_factory=dict)
    source: str = "heuristic"

    @property
    def fingerprint(self) -> str:
        return compute_fingerprint(self.rule_id, self.selector, self.snippet)


@dataclass
class WorkerResult:
    worker: str
    issues: list[IssueFinding]
    rule_outcomes: dict[str, tuple[str, int]]  # rule_id -> (outcome, element_count)


class CheckWorker(Protocol):
    name: str

    def run(self, snapshot: PageSnapshot) -> WorkerResult:
        ...


def _make_issue(rule_id: str, result_type: str, selector: str, snippet: str, measured: dict | None = None) -> IssueFinding:
    meta = config.RULE_WEIGHTS[rule_id]
    return IssueFinding(
        rule_id=rule_id,
        category=str(meta["category"]),
        wcag_ref=str(meta["wcag"]),
        wcag_level=str(meta["level"]),
        impact=str(meta["impact"]),
        result_type=result_type,
        selector=selector,
        snippet=snippet,
        measured=measured or {},
        source="heuristic",
    )


class ImageWorker:
    name = "image"

    def run(self, snapshot: PageSnapshot) -> WorkerResult:
        issues: list[IssueFinding] = []
        counts = {"image-alt": 0, "input-image-alt": 0, "role-img-alt": 0, "svg-img-alt": 0, "suspicious-alt-text": 0}
        seen_kinds = set()

        for img in snapshot.images:
            seen_kinds.add(img.kind)
            if img.kind == "img":
                if not img.has_alt_attr:
                    counts["image-alt"] += 1
                    issues.append(_make_issue("image-alt", "violation", img.selector, img.snippet, {"alt": None}))
                elif img.alt is not None and img.alt.strip() == "":
                    # AC-02: alt="" is valid for decorative images and is NOT a failure.
                    continue
                elif img.alt is not None and SUSPICIOUS_ALT_RE.match(img.alt.strip()):
                    counts["suspicious-alt-text"] += 1
                    issues.append(
                        _make_issue(
                            "suspicious-alt-text",
                            "needs_review",
                            img.selector,
                            img.snippet,
                            {"alt": img.alt.strip(), "reason": "Looks like a filename or generic placeholder word"},
                        )
                    )
            elif img.kind == "input-image":
                if not img.has_alt_attr or not (img.alt or "").strip():
                    if not img.accessible_name:
                        counts["input-image-alt"] += 1
                        issues.append(_make_issue("input-image-alt", "violation", img.selector, img.snippet))
            elif img.kind == "role-img":
                if not img.accessible_name:
                    counts["role-img-alt"] += 1
                    issues.append(_make_issue("role-img-alt", "violation", img.selector, img.snippet))
            elif img.kind == "svg-img":
                if not img.accessible_name:
                    counts["svg-img-alt"] += 1
                    issues.append(_make_issue("svg-img-alt", "violation", img.selector, img.snippet))

        outcomes: dict[str, tuple[str, int]] = {}
        kind_map = {
            "img": "image-alt",
            "input-image": "input-image-alt",
            "role-img": "role-img-alt",
            "svg-img": "svg-img-alt",
        }
        for kind, rule_id in kind_map.items():
            if kind not in seen_kinds:
                outcomes[rule_id] = ("not_applicable", 0)
            elif counts[rule_id] > 0:
                outcomes[rule_id] = ("failed", counts[rule_id])
            else:
                outcomes[rule_id] = ("passed", 0)
        if counts["suspicious-alt-text"] > 0:
            outcomes["suspicious-alt-text"] = ("needs_review", counts["suspicious-alt-text"])
        return WorkerResult(self.name, issues, outcomes)


class FormWorker:
    name = "form"

    def run(self, snapshot: PageSnapshot) -> WorkerResult:
        issues: list[IssueFinding] = []
        counts = {"label": 0, "select-name": 0, "placeholder-as-label": 0}
        has_select = False
        has_input = False

        for ctrl in snapshot.form_controls:
            if ctrl.tag_name == "select":
                has_select = True
                if not ctrl.has_label:
                    counts["select-name"] += 1
                    issues.append(_make_issue("select-name", "violation", ctrl.selector, ctrl.snippet, {"type": "select"}))
            else:
                has_input = True
                if not ctrl.has_label:
                    if ctrl.placeholder:
                        # SRS FR-22 rule: placeholder alone is flagged for review
                        counts["placeholder-as-label"] += 1
                        issues.append(
                            _make_issue(
                                "placeholder-as-label",
                                "needs_review",
                                ctrl.selector,
                                ctrl.snippet,
                                {"placeholder": ctrl.placeholder, "label_source": "placeholder-only"},
                            )
                        )
                        counts["label"] += 1
                        issues.append(
                            _make_issue(
                                "label",
                                "violation",
                                ctrl.selector,
                                ctrl.snippet,
                                {"placeholder": ctrl.placeholder, "reason": "No programmatic label associated"},
                            )
                        )
                    else:
                        counts["label"] += 1
                        issues.append(_make_issue("label", "violation", ctrl.selector, ctrl.snippet, {"type": ctrl.control_type}))

        outcomes: dict[str, tuple[str, int]] = {}
        outcomes["label"] = ("not_applicable", 0) if not has_input else (("failed", counts["label"]) if counts["label"] else ("passed", 0))
        outcomes["select-name"] = ("not_applicable", 0) if not has_select else (("failed", counts["select-name"]) if counts["select-name"] else ("passed", 0))
        if counts["placeholder-as-label"] > 0:
            outcomes["placeholder-as-label"] = ("needs_review", counts["placeholder-as-label"])
        return WorkerResult(self.name, issues, outcomes)


class ContrastWorker:
    name = "contrast"

    def run(self, snapshot: PageSnapshot) -> WorkerResult:
        issues: list[IssueFinding] = []
        fail_count = 0
        review_count = 0
        evaluated = 0

        for el in snapshot.text_elements:
            if el.has_complex_bg:
                review_count += 1
                issues.append(
                    _make_issue(
                        "contrast-needs-review",
                        "needs_review",
                        el.selector,
                        el.snippet,
                        {"reason": "Text sits over a CSS gradient or background image", "text_preview": el.text[:60]},
                    )
                )
                continue

            fg = parse_css_color(el.fg_raw)
            bg = parse_css_color(el.bg_raw)
            if not fg or not bg or fg[3] < 0.9 or bg[3] < 0.9:
                continue

            evaluated += 1
            fg_rgb = (fg[0], fg[1], fg[2])
            bg_rgb = (bg[0], bg[1], bg[2])
            ratio = contrast_ratio(fg_rgb, bg_rgb)
            is_large = el.font_size_px >= 24.0 or (el.is_bold and el.font_size_px >= 18.66)
            threshold = 3.0 if is_large else 4.5

            if ratio < threshold:
                fail_count += 1
                suggested_fg, ratio_after = suggest_accessible_fg(fg_rgb, bg_rgb, threshold)
                issues.append(
                    _make_issue(
                        "color-contrast",
                        "violation",
                        el.selector,
                        el.snippet,
                        {
                            "ratio": round(ratio, 2),
                            "required": threshold,
                            "foreground": f"#{fg[0]:02x}{fg[1]:02x}{fg[2]:02x}",
                            "background": f"#{bg[0]:02x}{bg[1]:02x}{bg[2]:02x}",
                            "font_size_px": round(el.font_size_px, 1),
                            "is_large_text": is_large,
                            "suggested_fg": suggested_fg,
                            "ratio_with_suggestion": ratio_after,
                        },
                    )
                )

        outcomes: dict[str, tuple[str, int]] = {}
        if evaluated == 0:
            outcomes["color-contrast"] = ("not_applicable", 0)
        elif fail_count > 0:
            outcomes["color-contrast"] = ("failed", fail_count)
        else:
            outcomes["color-contrast"] = ("passed", 0)
        if review_count > 0:
            outcomes["contrast-needs-review"] = ("needs_review", review_count)
        return WorkerResult(self.name, issues, outcomes)


class LanguageWorker:
    name = "language"

    def run(self, snapshot: PageSnapshot) -> WorkerResult:
        issues: list[IssueFinding] = []
        outcomes: dict[str, tuple[str, int]] = {}

        if not snapshot.has_html_lang_attr or not (snapshot.html_lang or "").strip():
            issues.append(_make_issue("html-has-lang", "violation", "html", "<html>", {"lang": None}))
            outcomes["html-has-lang"] = ("failed", 1)
            outcomes["html-lang-valid"] = ("not_applicable", 0)
        else:
            outcomes["html-has-lang"] = ("passed", 0)
            lang = (snapshot.html_lang or "").strip()
            if not BCP47_RE.match(lang):
                issues.append(_make_issue("html-lang-valid", "violation", "html", f'<html lang="{lang}">', {"lang": lang}))
                outcomes["html-lang-valid"] = ("failed", 1)
            else:
                outcomes["html-lang-valid"] = ("passed", 0)

        if not snapshot.page_title.strip():
            issues.append(_make_issue("document-title", "violation", "head > title", "<title></title>", {"title": ""}))
            outcomes["document-title"] = ("failed", 1)
        else:
            outcomes["document-title"] = ("passed", 0)

        return WorkerResult(self.name, issues, outcomes)


class HeadingWorker:
    name = "heading"

    def run(self, snapshot: PageSnapshot) -> WorkerResult:
        issues: list[IssueFinding] = []
        order_fails = 0
        empty_fails = 0
        has_h1 = any(h.level == 1 and h.text for h in snapshot.headings)

        if not has_h1:
            issues.append(
                _make_issue(
                    "page-has-heading-one",
                    "best_practice",
                    "body",
                    "<body> (no <h1> found)</body>",
                    {"heading_count": len(snapshot.headings)},
                )
            )

        prev_level = 0
        for h in snapshot.headings:
            if not h.text:
                empty_fails += 1
                issues.append(_make_issue("empty-heading", "best_practice", h.selector, h.snippet, {"level": h.level}))
            if prev_level > 0 and h.level > prev_level + 1:
                order_fails += 1
                issues.append(
                    _make_issue(
                        "heading-order",
                        "best_practice",
                        h.selector,
                        h.snippet,
                        {"previous_level": prev_level, "level": h.level, "expected_level": prev_level + 1},
                    )
                )
            prev_level = h.level

        # Heading problems are best-practice and do not affect the WCAG automated-check score.
        outcomes: dict[str, tuple[str, int]] = {
            "page-has-heading-one": ("best_practice", 1) if not has_h1 else ("passed", 0),
            "heading-order": ("best_practice", order_fails) if order_fails else ("passed", 0),
            "empty-heading": ("best_practice", empty_fails) if empty_fails else ("passed", 0),
        }
        return WorkerResult(self.name, issues, outcomes)


class NameWorker:
    name = "name"

    def run(self, snapshot: PageSnapshot) -> WorkerResult:
        issues: list[IssueFinding] = []
        counts = {"button-name": 0, "input-button-name": 0, "link-name": 0}
        seen = {"button": False, "input-button": False, "link": False}

        for item in snapshot.interactives:
            seen[item.kind] = True
            if not item.accessible_name:
                rule_id = "button-name" if item.kind == "button" else ("input-button-name" if item.kind == "input-button" else "link-name")
                counts[rule_id] += 1
                issues.append(_make_issue(rule_id, "violation", item.selector, item.snippet, {"kind": item.kind}))

        outcomes: dict[str, tuple[str, int]] = {
            "button-name": ("not_applicable", 0) if not seen["button"] else (("failed", counts["button-name"]) if counts["button-name"] else ("passed", 0)),
            "input-button-name": ("not_applicable", 0) if not seen["input-button"] else (("failed", counts["input-button-name"]) if counts["input-button-name"] else ("passed", 0)),
            "link-name": ("not_applicable", 0) if not seen["link"] else (("failed", counts["link-name"]) if counts["link-name"] else ("passed", 0)),
        }

        # Meta viewport zoom check (FR-27)
        if snapshot.viewport_meta:
            vp = snapshot.viewport_meta.lower()
            zoom_disabled = "user-scalable=no" in vp.replace(" ", "") or "user-scalable=0" in vp.replace(" ", "")
            max_scale_match = re.search(r"maximum-scale\s*=\s*([\d.]+)", vp)
            if max_scale_match and float(max_scale_match.group(1)) < 2.0:
                zoom_disabled = True
            if zoom_disabled:
                issues.append(
                    _make_issue(
                        "meta-viewport",
                        "violation",
                        'meta[name="viewport"]',
                        f'<meta name="viewport" content="{snapshot.viewport_meta}">',
                        {"content": snapshot.viewport_meta},
                    )
                )
                outcomes["meta-viewport"] = ("failed", 1)
            else:
                outcomes["meta-viewport"] = ("passed", 0)

        # Duplicate ARIA IDs (FR-27)
        if snapshot.duplicate_aria_ids:
            for eid, snip in snapshot.duplicate_aria_ids:
                issues.append(_make_issue("duplicate-id-aria", "violation", f"#{eid}", snip, {"duplicate_id": eid}))
            outcomes["duplicate-id-aria"] = ("failed", len(snapshot.duplicate_aria_ids))

        return WorkerResult(self.name, issues, outcomes)


def default_workers() -> list[CheckWorker]:
    return [
        ImageWorker(),
        FormWorker(),
        ContrastWorker(),
        LanguageWorker(),
        HeadingWorker(),
        NameWorker(),
    ]
