"""Immutable rendered-page Snapshot builder shared safely across worker threads."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from bs4 import BeautifulSoup, Tag

import config

NAMED_COLORS: dict[str, tuple[int, int, int]] = {
    "black": (0, 0, 0),
    "white": (255, 255, 255),
    "red": (255, 0, 0),
    "green": (0, 128, 0),
    "blue": (0, 0, 255),
    "yellow": (255, 255, 0),
    "cyan": (0, 255, 255),
    "magenta": (255, 0, 255),
    "gray": (128, 128, 128),
    "grey": (128, 128, 128),
    "silver": (192, 192, 192),
    "maroon": (128, 0, 0),
    "olive": (128, 128, 0),
    "purple": (128, 0, 128),
    "teal": (0, 128, 128),
    "navy": (0, 0, 128),
    "orange": (255, 165, 0),
    "pink": (255, 192, 203),
    "brown": (165, 42, 42),
    "lightgray": (211, 211, 211),
    "lightgrey": (211, 211, 211),
    "darkgray": (169, 169, 169),
    "darkgrey": (169, 169, 169),
    "dimgray": (105, 105, 105),
    "dimgrey": (105, 105, 105),
    "whitesmoke": (245, 245, 245),
    "gainsboro": (220, 220, 220),
}

STYLE_DECL_RE = re.compile(r"([a-zA-Z\-]+)\s*:\s*([^;]+)")
CSS_RULE_RE = re.compile(r"([^{}]+)\{([^{}]+)\}")
HEX_COLOR_RE = re.compile(r"^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")
RGB_RE = re.compile(r"^rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)$", re.IGNORECASE)
FONT_PX_RE = re.compile(r"([\d.]+)\s*(px|pt|rem|em)", re.IGNORECASE)


def parse_css_color(value: str) -> tuple[int, int, int, float] | None:
    """Parse hex, rgb/rgba, or named CSS color into (r, g, b, alpha)."""
    if not value:
        return None
    v = value.strip().lower()
    if "!important" in v:
        v = v.replace("!important", "").strip()
    if v in ("transparent",):
        return (0, 0, 0, 0.0)
    if v in NAMED_COLORS:
        r, g, b = NAMED_COLORS[v]
        return (r, g, b, 1.0)
    m = HEX_COLOR_RE.match(v)
    if m:
        h = m.group(1)
        if len(h) == 3:
            r, g, b = int(h[0] * 2, 16), int(h[1] * 2, 16), int(h[2] * 2, 16)
            return (r, g, b, 1.0)
        if len(h) == 6:
            return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), 1.0)
        if len(h) == 8:
            return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), int(h[6:8], 16) / 255.0)
    m = RGB_RE.match(v)
    if m:
        r = max(0, min(255, round(float(m.group(1)))))
        g = max(0, min(255, round(float(m.group(2)))))
        b = max(0, min(255, round(float(m.group(3)))))
        a = float(m.group(4)) if m.group(4) is not None else 1.0
        return (r, g, b, max(0.0, min(1.0, a)))
    return None


def parse_inline_style(style_str: str) -> dict[str, str]:
    decls: dict[str, str] = {}
    for prop, val in STYLE_DECL_RE.findall(style_str or ""):
        decls[prop.strip().lower()] = val.strip().replace("!important", "").strip()
    return decls


def parse_stylesheet_rules(css_text: str) -> list[tuple[str, dict[str, str]]]:
    cleaned = re.sub(r"/\*.*?\*/", "", css_text or "", flags=re.DOTALL)
    # Strip @media / @keyframes blocks safely for basic heuristic parsing
    rules: list[tuple[str, dict[str, str]]] = []
    for selector_group, body in CSS_RULE_RE.findall(cleaned):
        selector_group = selector_group.strip()
        if selector_group.startswith("@"):
            continue
        decls = parse_inline_style(body)
        if not decls:
            continue
        for sel in selector_group.split(","):
            sel = sel.strip()
            if sel and ":" not in sel:
                rules.append((sel, decls))
    return rules


def parse_font_size_px(val: str | None) -> float:
    if not val:
        return 16.0
    m = FONT_PX_RE.search(val)
    if not m:
        return 16.0
    num = float(m.group(1))
    unit = m.group(2).lower()
    if unit == "pt":
        return num * (96.0 / 72.0)
    if unit in ("rem", "em"):
        return num * 16.0
    return num


def is_bold_weight(val: str | None) -> bool:
    if not val:
        return False
    v = val.strip().lower()
    if v in ("bold", "bolder"):
        return True
    try:
        return int(v) >= 700
    except ValueError:
        return False


def build_css_selector(tag: Tag) -> str:
    """Create a stable, readable CSS selector for an element."""
    tag_name = tag.name.lower()
    el_id = tag.get("id")
    if isinstance(el_id, str) and el_id.strip():
        return f"{tag_name}#{el_id.strip()}"
    classes = tag.get("class")
    if isinstance(classes, list) and classes:
        cls = ".".join(c for c in classes[:2] if c)
        if cls:
            return f"{tag_name}.{cls}"
    # Include positional index among siblings of same tag
    parent = tag.parent
    if isinstance(parent, Tag):
        siblings = [s for s in parent.find_all(tag_name, recursive=False)]
        if len(siblings) > 1:
            idx = siblings.index(tag) + 1
            return f"{tag_name}:nth-of-type({idx})"
    return tag_name


def truncate_snippet(raw: str) -> str:
    collapsed = re.sub(r"\s+", " ", raw.strip())
    if len(collapsed) <= config.MAX_SNIPPET_LENGTH:
        return collapsed
    return collapsed[: config.MAX_SNIPPET_LENGTH - 3] + "..."


def is_hidden(tag: Tag) -> bool:
    """FR-21..28 rule: hidden elements excluded from the accessibility tree are not reported."""
    cur: Tag | None = tag
    while isinstance(cur, Tag):
        if cur.has_attr("hidden"):
            return True
        if str(cur.get("aria-hidden", "")).lower() == "true":
            return True
        if cur.name == "input" and str(cur.get("type", "")).lower() == "hidden":
            return True
        style = parse_inline_style(str(cur.get("style", "")))
        if style.get("display", "").lower() == "none" or style.get("visibility", "").lower() == "hidden":
            return True
        cur = cur.parent if isinstance(cur.parent, Tag) else None
    return False


def _selector_matches_simple(tag: Tag, selector: str) -> bool:
    sel = selector.strip()
    if sel in ("*",):
        return True
    if sel.startswith("#"):
        return str(tag.get("id", "")) == sel[1:]
    if sel.startswith("."):
        classes = tag.get("class") or []
        return sel[1:] in classes
    if "#" in sel:
        t, i = sel.split("#", 1)
        return tag.name == t.lower() and str(tag.get("id", "")) == i
    if "." in sel:
        t, c = sel.split(".", 1)
        classes = tag.get("class") or []
        return tag.name == t.lower() and c in classes
    return tag.name == sel.lower()


def _selector_specificity(selector: str) -> int:
    if "#" in selector:
        return 100
    if "." in selector:
        return 10
    if selector == "*":
        return 0
    return 1


def _resolve_styles(tag: Tag, css_rules: list[tuple[str, dict[str, str]]]) -> dict[str, str]:
    matched: list[tuple[int, int, dict[str, str]]] = []
    for idx, (sel, decls) in enumerate(css_rules):
        # Support only single simple selectors for fast, bounded, deterministic resolution
        if any(ch in sel for ch in (" ", ">", "+", "~", "[")):
            continue
        if _selector_matches_simple(tag, sel):
            matched.append((_selector_specificity(sel), idx, decls))
    matched.sort(key=lambda item: (item[0], item[1]))
    resolved: dict[str, str] = {}
    for _, _, decls in matched:
        resolved.update(decls)
    resolved.update(parse_inline_style(str(tag.get("style", ""))))
    return resolved


def _resolve_effective_colors(tag: Tag, css_rules: list[tuple[str, dict[str, str]]]) -> tuple[dict[str, str], str | None, str | None, bool]:
    """Return (own_style, color_value, effective_bg_value, has_gradient_or_bg_image)."""
    own = _resolve_styles(tag, css_rules)
    fg: str | None = own.get("color")
    bg: str | None = None
    has_complex_bg = False

    cur: Tag | None = tag
    while isinstance(cur, Tag):
        st = own if cur is tag else _resolve_styles(cur, css_rules)
        if fg is None and st.get("color"):
            fg = st["color"]
        bg_img = (st.get("background-image") or "") + " " + (st.get("background") or "")
        if "gradient(" in bg_img.lower() or "url(" in bg_img.lower():
            has_complex_bg = True
        if bg is None:
            cand = st.get("background-color")
            if not cand and st.get("background"):
                # Extract simple color token from shorthand background
                bg_token = st["background"].split()[0]
                if parse_css_color(bg_token) is not None:
                    cand = bg_token
            if cand:
                parsed = parse_css_color(cand)
                if parsed and parsed[3] > 0.1:
                    bg = cand
        cur = cur.parent if isinstance(cur.parent, Tag) else None

    if bg is None:
        bg = "#ffffff"
    if fg is None:
        fg = "#000000"
    return own, fg, bg, has_complex_bg


@dataclass(frozen=True)
class ImageRecord:
    selector: str
    snippet: str
    kind: str  # img | input-image | role-img | svg-img
    alt: str | None
    has_alt_attr: bool
    accessible_name: str


@dataclass(frozen=True)
class FormControlRecord:
    selector: str
    snippet: str
    tag_name: str
    control_type: str
    has_label: bool
    label_source: str  # label-for | wrapping | aria-label | aria-labelledby | title | none
    placeholder: str | None


@dataclass(frozen=True)
class TextContrastRecord:
    selector: str
    snippet: str
    text: str
    fg_raw: str
    bg_raw: str
    font_size_px: float
    is_bold: bool
    has_complex_bg: bool
    has_explicit_style: bool


@dataclass(frozen=True)
class HeadingRecord:
    selector: str
    snippet: str
    level: int
    text: str


@dataclass(frozen=True)
class InteractiveNameRecord:
    selector: str
    snippet: str
    kind: str  # button | input-button | link
    accessible_name: str


@dataclass(frozen=True)
class PageSnapshot:
    """Frozen immutable snapshot consumed concurrently by all 6 analysis workers (CR-01)."""

    source_type: str
    url: str
    viewport: str
    page_title: str
    html_lang: str | None
    has_html_lang_attr: bool
    viewport_meta: str | None
    images: tuple[ImageRecord, ...]
    form_controls: tuple[FormControlRecord, ...]
    text_elements: tuple[TextContrastRecord, ...]
    headings: tuple[HeadingRecord, ...]
    interactives: tuple[InteractiveNameRecord, ...]
    duplicate_aria_ids: tuple[tuple[str, str], ...]  # (id, snippet)
    not_tested: tuple[str, ...] = field(default_factory=tuple)


def _get_aria_labelledby_text(soup: BeautifulSoup, id_map: dict[str, Tag], attr_val: str | None) -> str:
    if not attr_val:
        return ""
    parts: list[str] = []
    for ref_id in str(attr_val).split():
        target = id_map.get(ref_id)
        if target:
            txt = target.get_text(" ", strip=True)
            if txt:
                parts.append(txt)
    return " ".join(parts).strip()


def _accessible_name(tag: Tag, id_map: dict[str, Tag]) -> str:
    lbl = _get_aria_labelledby_text(None, id_map, tag.get("aria-labelledby"))
    if lbl:
        return lbl
    aria_label = str(tag.get("aria-label") or "").strip()
    if aria_label:
        return aria_label
    txt = tag.get_text(" ", strip=True)
    if txt:
        return txt
    # Check nested img alt text
    for img in tag.find_all("img"):
        alt = str(img.get("alt") or "").strip()
        if alt:
            return alt
    # Check nested SVG title
    svg_title = tag.find("title")
    if svg_title and svg_title.get_text(strip=True):
        return svg_title.get_text(strip=True)
    title_attr = str(tag.get("title") or "").strip()
    if title_attr:
        return title_attr
    return ""


def build_snapshot(
    html: str,
    source_type: str,
    url: str,
    viewport: str,
    external_css: list[str] | None = None,
) -> PageSnapshot:
    """Parse HTML once on the capture thread and return an immutable PageSnapshot."""
    soup = BeautifulSoup(html, "html.parser")

    # Collect inline <style> + optional external CSS rules
    css_chunks: list[str] = list(external_css or [])
    for st_tag in soup.find_all("style"):
        css_chunks.append(st_tag.get_text("\n"))
    css_rules = parse_stylesheet_rules("\n".join(css_chunks))

    # Map element IDs and detect duplicates
    id_map: dict[str, Tag] = {}
    id_counts: dict[str, list[Tag]] = {}
    for el in soup.find_all(id=True):
        eid = str(el.get("id") or "").strip()
        if not eid:
            continue
        id_map.setdefault(eid, el)
        id_counts.setdefault(eid, []).append(el)

    referenced_aria_ids: set[str] = set()
    for el in soup.find_all(True):
        for attr in ("aria-labelledby", "aria-describedby", "aria-controls", "aria-owns"):
            val = el.get(attr)
            if val:
                for ref in str(val).split():
                    referenced_aria_ids.add(ref)

    duplicate_aria_ids: list[tuple[str, str]] = []
    for eid, tags in id_counts.items():
        if len(tags) > 1 and eid in referenced_aria_ids:
            duplicate_aria_ids.append((eid, truncate_snippet(str(tags[0]))))

    # Language & title
    html_tag = soup.find("html")
    has_html_lang_attr = bool(html_tag and html_tag.has_attr("lang"))
    html_lang = str(html_tag.get("lang")).strip() if has_html_lang_attr else None
    title_tag = soup.find("title")
    page_title = title_tag.get_text(" ", strip=True) if title_tag else ""

    # Viewport meta
    vp_meta_tag = soup.find("meta", attrs={"name": re.compile(r"^viewport$", re.I)})
    viewport_meta = str(vp_meta_tag.get("content") or "") if vp_meta_tag else None

    # Images (FR-21)
    images: list[ImageRecord] = []
    for img in soup.find_all("img"):
        if is_hidden(img):
            continue
        has_alt = img.has_attr("alt")
        alt_val = str(img.get("alt")) if has_alt else None
        images.append(
            ImageRecord(
                selector=build_css_selector(img),
                snippet=truncate_snippet(str(img)),
                kind="img",
                alt=alt_val,
                has_alt_attr=has_alt,
                accessible_name=_accessible_name(img, id_map),
            )
        )
    for inp in soup.find_all("input", attrs={"type": re.compile(r"^image$", re.I)}):
        if is_hidden(inp):
            continue
        has_alt = inp.has_attr("alt")
        alt_val = str(inp.get("alt")) if has_alt else None
        images.append(
            ImageRecord(
                selector=build_css_selector(inp),
                snippet=truncate_snippet(str(inp)),
                kind="input-image",
                alt=alt_val,
                has_alt_attr=has_alt,
                accessible_name=str(inp.get("aria-label") or _get_aria_labelledby_text(soup, id_map, inp.get("aria-labelledby")) or "").strip(),
            )
        )
    for el in soup.find_all(attrs={"role": re.compile(r"^img$", re.I)}):
        if is_hidden(el) or el.name in ("img", "svg"):
            continue
        images.append(
            ImageRecord(
                selector=build_css_selector(el),
                snippet=truncate_snippet(str(el)),
                kind="role-img",
                alt=None,
                has_alt_attr=False,
                accessible_name=_accessible_name(el, id_map),
            )
        )
    for svg in soup.find_all("svg"):
        if is_hidden(svg):
            continue
        if str(svg.get("role", "")).lower() == "img":
            images.append(
                ImageRecord(
                    selector=build_css_selector(svg),
                    snippet=truncate_snippet(str(svg)),
                    kind="svg-img",
                    alt=None,
                    has_alt_attr=False,
                    accessible_name=_accessible_name(svg, id_map),
                )
            )

    # Form labels (FR-22)
    label_for_ids = {
        str(lbl.get("for")).strip()
        for lbl in soup.find_all("label", attrs={"for": True})
        if lbl.get_text(" ", strip=True)
    }
    form_controls: list[FormControlRecord] = []
    for ctrl in soup.find_all(["input", "select", "textarea"]):
        if is_hidden(ctrl):
            continue
        ctype = str(ctrl.get("type") or "text").lower() if ctrl.name == "input" else ctrl.name
        if ctrl.name == "input" and ctype in ("hidden", "submit", "reset", "button", "image"):
            continue
        ctrl_id = str(ctrl.get("id") or "").strip()
        label_source = "none"
        has_label = False
        if ctrl_id and ctrl_id in label_for_ids:
            has_label, label_source = True, "label-for"
        elif ctrl.find_parent("label") is not None and ctrl.find_parent("label").get_text(" ", strip=True):
            has_label, label_source = True, "wrapping"
        elif str(ctrl.get("aria-label") or "").strip():
            has_label, label_source = True, "aria-label"
        elif _get_aria_labelledby_text(soup, id_map, ctrl.get("aria-labelledby")):
            has_label, label_source = True, "aria-labelledby"
        elif str(ctrl.get("title") or "").strip():
            has_label, label_source = True, "title"
        placeholder = str(ctrl.get("placeholder")).strip() if ctrl.has_attr("placeholder") else None
        form_controls.append(
            FormControlRecord(
                selector=build_css_selector(ctrl),
                snippet=truncate_snippet(str(ctrl)),
                tag_name=ctrl.name,
                control_type=ctype,
                has_label=has_label,
                label_source=label_source,
                placeholder=placeholder,
            )
        )

    # Text contrast elements (FR-23) — bounded scan of visible text elements with inline/CSS colors
    text_elements: list[TextContrastRecord] = []
    candidate_tags = ("p", "span", "a", "li", "label", "h1", "h2", "h3", "h4", "h5", "h6", "button", "td", "th", "small", "div")
    for el in soup.find_all(candidate_tags):
        if len(text_elements) >= 250:
            break
        if is_hidden(el):
            continue
        # Only inspect leaf-ish elements with direct text
        direct_text = "".join(t for t in el.find_all(string=True, recursive=False)).strip()
        if not direct_text:
            continue
        own_style, fg, bg, has_complex_bg = _resolve_effective_colors(el, css_rules)
        has_explicit = bool(own_style.get("color") or own_style.get("background-color") or own_style.get("background") or has_complex_bg)
        if not has_explicit:
            continue
        text_elements.append(
            TextContrastRecord(
                selector=build_css_selector(el),
                snippet=truncate_snippet(str(el)),
                text=direct_text[:120],
                fg_raw=fg,
                bg_raw=bg,
                font_size_px=parse_font_size_px(own_style.get("font-size")),
                is_bold=is_bold_weight(own_style.get("font-weight")),
                has_complex_bg=has_complex_bg,
                has_explicit_style=has_explicit,
            )
        )

    # Headings (FR-25)
    headings: list[HeadingRecord] = []
    for h in soup.find_all(["h1", "h2", "h3", "h4", "h5", "h6"]):
        if is_hidden(h):
            continue
        headings.append(
            HeadingRecord(
                selector=build_css_selector(h),
                snippet=truncate_snippet(str(h)),
                level=int(h.name[1]),
                text=h.get_text(" ", strip=True),
            )
        )

    # Buttons & links (FR-26, FR-27)
    interactives: list[InteractiveNameRecord] = []
    for btn in soup.find_all("button"):
        if is_hidden(btn):
            continue
        interactives.append(
            InteractiveNameRecord(
                selector=build_css_selector(btn),
                snippet=truncate_snippet(str(btn)),
                kind="button",
                accessible_name=_accessible_name(btn, id_map),
            )
        )
    for inp in soup.find_all("input", attrs={"type": re.compile(r"^(button|submit|reset)$", re.I)}):
        if is_hidden(inp):
            continue
        name = str(inp.get("value") or inp.get("aria-label") or _get_aria_labelledby_text(soup, id_map, inp.get("aria-labelledby")) or "").strip()
        interactives.append(
            InteractiveNameRecord(
                selector=build_css_selector(inp),
                snippet=truncate_snippet(str(inp)),
                kind="input-button",
                accessible_name=name,
            )
        )
    for a in soup.find_all("a", href=True):
        if is_hidden(a):
            continue
        interactives.append(
            InteractiveNameRecord(
                selector=build_css_selector(a),
                snippet=truncate_snippet(str(a)),
                kind="link",
                accessible_name=_accessible_name(a, id_map),
            )
        )

    not_tested: list[str] = []
    iframes = soup.find_all("iframe")
    if iframes:
        not_tested.append(f"{len(iframes)} embedded iframe(s) were not inspected (cross-origin frames cannot be audited directly).")
    if source_type == "upload":
        not_tested.append("External stylesheets, images, and JavaScript-rendered DOM states were disabled/not loaded for uploaded HTML files.")

    return PageSnapshot(
        source_type=source_type,
        url=url,
        viewport=viewport,
        page_title=page_title,
        html_lang=html_lang,
        has_html_lang_attr=has_html_lang_attr,
        viewport_meta=viewport_meta,
        images=tuple(images),
        form_controls=tuple(form_controls),
        text_elements=tuple(text_elements),
        headings=tuple(headings),
        interactives=tuple(interactives),
        duplicate_aria_ids=tuple(duplicate_aria_ids),
        not_tested=tuple(not_tested),
    )
