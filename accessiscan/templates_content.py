"""Curated built-in rule explanations and template fixes (FR-38, no AI required)."""

from __future__ import annotations

import re

RULE_TEMPLATES: dict[str, dict[str, str]] = {
    "image-alt": {
        "title": "Image has no alternative text",
        "why_it_matters": "Screen reader users cannot see the image and rely on the alt attribute to understand its meaning or purpose.",
        "affected_users": "Blind and low-vision users using screen readers, and users with images disabled.",
        "guidance": "Describe the information conveyed by the image concisely (avoid phrases like 'image of'). If the image is purely decorative, use alt=\"\".",
        "reference_url": "https://www.w3.org/WAI/WCAG22/Understanding/non-text-content.html",
    },
    "input-image-alt": {
        "title": "Image button has no alternative text",
        "why_it_matters": "Graphical submit buttons without alt text are announced only as an unlabelled button or file path.",
        "affected_users": "Screen reader and voice-control users.",
        "guidance": "Add an alt attribute that states the action performed by the button (for example, alt=\"Search\").",
        "reference_url": "https://www.w3.org/WAI/WCAG22/Understanding/non-text-content.html",
    },
    "role-img-alt": {
        "title": "Element with role=\"img\" has no accessible name",
        "why_it_matters": "Non-<img> elements marked as images require an accessible name so assistive technology can convey what they represent.",
        "affected_users": "Screen reader users.",
        "guidance": "Add a concise aria-label or aria-labelledby attribute, or mark purely decorative graphics with aria-hidden=\"true\".",
        "reference_url": "https://www.w3.org/WAI/WCAG22/Understanding/non-text-content.html",
    },
    "svg-img-alt": {
        "title": "SVG image has no accessible name",
        "why_it_matters": "Meaningful inline SVGs with role=\"img\" are silent or confusing without a <title> or aria-label.",
        "affected_users": "Screen reader users.",
        "guidance": "Add a <title> element inside the SVG (referenced with aria-labelledby) or an aria-label attribute.",
        "reference_url": "https://www.w3.org/WAI/WCAG22/Understanding/non-text-content.html",
    },
    "suspicious-alt-text": {
        "title": "Image alt text may not be meaningful",
        "why_it_matters": "Alt text such as a filename or generic word ('image', 'photo') adds noise instead of describing the image.",
        "affected_users": "Screen reader users.",
        "guidance": "Review the image manually: replace filenames or generic words with a concise description, or use alt=\"\" if decorative.",
        "reference_url": "https://www.w3.org/WAI/tutorials/images/",
    },
    "label": {
        "title": "Form field has no label",
        "why_it_matters": "Without a programmatic label, screen readers cannot announce what information the user should enter, and clicking the text will not focus the input.",
        "affected_users": "Screen reader users, voice-control users, and users with motor or cognitive disabilities.",
        "guidance": "Associate a visible <label for=\"id\"> element with every input, or wrap the input inside a <label>. Avoid relying on placeholder text alone.",
        "reference_url": "https://www.w3.org/WAI/WCAG22/Understanding/labels-or-instructions.html",
    },
    "select-name": {
        "title": "Select dropdown has no accessible label",
        "why_it_matters": "An unlabelled <select> prevents users from knowing which option category they are choosing.",
        "affected_users": "Screen reader and keyboard users.",
        "guidance": "Link a visible <label for=\"...\"> to the <select> element's id attribute.",
        "reference_url": "https://www.w3.org/WAI/WCAG22/Understanding/name-role-value.html",
    },
    "placeholder-as-label": {
        "title": "Form field uses placeholder instead of a visible label",
        "why_it_matters": "Placeholder text disappears once the user begins typing and often has low contrast, increasing errors and cognitive load.",
        "affected_users": "Users with cognitive disabilities, low-vision users, and screen reader users.",
        "guidance": "Keep a persistent, visible <label> associated with the input and use placeholder only for optional format hints.",
        "reference_url": "https://www.w3.org/WAI/tutorials/forms/labels/",
    },
    "color-contrast": {
        "title": "Text contrast is too low",
        "why_it_matters": "Text that does not meet WCAG AA contrast ratios (4.5:1 normal, 3:1 large text) is hard or impossible to read for many users.",
        "affected_users": "Low-vision users, older adults, color-blind users, and anyone viewing a screen in bright light.",
        "guidance": "Darken the foreground text color or lighten the background until the measured luminance ratio reaches at least 4.5:1 (or 3:1 for large text ≥ 24px / 18.66px bold).",
        "reference_url": "https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html",
    },
    "contrast-needs-review": {
        "title": "Text contrast over gradient or image needs review",
        "why_it_matters": "Automated rules cannot reliably measure contrast when text sits over a CSS gradient or background image.",
        "affected_users": "Low-vision users and users with color-vision deficiencies.",
        "guidance": "Manually verify the worst-case pixel contrast behind the text using a contrast checker, or add a solid/translucent backdrop.",
        "reference_url": "https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html",
    },
    "html-has-lang": {
        "title": "Page is missing a language attribute",
        "why_it_matters": "Without lang on <html>, screen readers may use the wrong default pronunciation engine, making the page hard to understand.",
        "affected_users": "Screen reader users and multilingual readers.",
        "guidance": "Add a valid BCP 47 language tag to the root element, such as <html lang=\"en\">.",
        "reference_url": "https://www.w3.org/WAI/WCAG22/Understanding/language-of-page.html",
    },
    "html-lang-valid": {
        "title": "Page language attribute is invalid",
        "why_it_matters": "Malformed or empty lang values prevent assistive technology from switching to the right pronunciation rules.",
        "affected_users": "Screen reader users.",
        "guidance": "Use a valid BCP 47 language subtag (for example, en, en-US, ur, fr, es).",
        "reference_url": "https://www.w3.org/WAI/WCAG22/Understanding/language-of-page.html",
    },
    "document-title": {
        "title": "Page is missing a descriptive <title>",
        "why_it_matters": "The page title is the first thing screen readers announce and identifies the page across browser tabs and bookmarks.",
        "affected_users": "All users, especially screen reader and cognitive-disability users.",
        "guidance": "Add a concise, unique <title> element inside <head> describing the page topic and site name.",
        "reference_url": "https://www.w3.org/WAI/WCAG22/Understanding/page-titled.html",
    },
    "heading-order": {
        "title": "Heading level is skipped",
        "why_it_matters": "Skipping heading levels (for example, jumping from <h2> to <h4>) disrupts the document outline used for rapid keyboard navigation.",
        "affected_users": "Screen reader users navigating by headings.",
        "guidance": "This is a best-practice finding (not a WCAG failure by itself). Choose heading levels sequentially and style visual sizes with CSS.",
        "reference_url": "https://www.w3.org/WAI/tutorials/page-structure/headings/",
    },
    "page-has-heading-one": {
        "title": "Page does not have a level-1 heading (<h1>)",
        "why_it_matters": "A clear <h1> establishes the main subject of the page and gives screen reader users a reliable starting landmark.",
        "affected_users": "Screen reader users and users scanning the page.",
        "guidance": "This is a best-practice finding. Include one <h1> describing the primary page content.",
        "reference_url": "https://www.w3.org/WAI/tutorials/page-structure/headings/",
    },
    "empty-heading": {
        "title": "Heading element is empty",
        "why_it_matters": "Empty heading tags appear in the screen reader heading list with no announcement.",
        "affected_users": "Screen reader users.",
        "guidance": "This is a best-practice finding. Provide visible heading text or remove the empty heading element.",
        "reference_url": "https://www.w3.org/WAI/tutorials/page-structure/headings/",
    },
    "button-name": {
        "title": "Button has no accessible name",
        "why_it_matters": "Icon-only or empty buttons are announced simply as 'button', giving no clue what activating them will do.",
        "affected_users": "Screen reader and voice-control users.",
        "guidance": "Provide visible text inside <button> or add a descriptive aria-label (for example, aria-label=\"Close dialog\").",
        "reference_url": "https://www.w3.org/WAI/WCAG22/Understanding/name-role-value.html",
    },
    "input-button-name": {
        "title": "Input button has no accessible name",
        "why_it_matters": "An <input type=\"button|submit|reset\"> without a value or label cannot be identified by assistive technologies.",
        "affected_users": "Screen reader and voice-control users.",
        "guidance": "Add a clear value attribute (or aria-label) describing the action.",
        "reference_url": "https://www.w3.org/WAI/WCAG22/Understanding/name-role-value.html",
    },
    "link-name": {
        "title": "Link has no accessible name",
        "why_it_matters": "Links without text or aria-label force screen reader users to guess the destination from the raw URL.",
        "affected_users": "Screen reader and keyboard users.",
        "guidance": "Add descriptive link text inside <a>, alt text on a wrapped <img>, or an aria-label attribute.",
        "reference_url": "https://www.w3.org/WAI/WCAG22/Understanding/link-purpose-in-context.html",
    },
    "meta-viewport": {
        "title": "Pinch-to-zoom is disabled by viewport meta tag",
        "why_it_matters": "Setting user-scalable=no or maximum-scale=1 prevents low-vision users from magnifying text on mobile devices.",
        "affected_users": "Low-vision and older mobile users.",
        "guidance": "Remove user-scalable=no and ensure maximum-scale is at least 2 (or omit it altogether).",
        "reference_url": "https://www.w3.org/WAI/WCAG22/Understanding/resize-text.html",
    },
    "duplicate-id-aria": {
        "title": "Duplicate ID referenced by ARIA attribute",
        "why_it_matters": "Duplicate element IDs break aria-labelledby, aria-describedby, and label associations so screen readers may read the wrong text.",
        "affected_users": "Screen reader users.",
        "guidance": "Ensure every id value referenced by ARIA or <label for> is unique within the document.",
        "reference_url": "https://www.w3.org/WAI/WCAG22/Understanding/name-role-value.html",
    },
}


def get_rule_template(rule_id: str) -> dict[str, str]:
    return RULE_TEMPLATES.get(
        rule_id,
        {
            "title": rule_id.replace("-", " ").capitalize(),
            "why_it_matters": "This automated check identified a potential accessibility barrier.",
            "affected_users": "Users relying on assistive technology or alternative navigation.",
            "guidance": "Inspect the element against WCAG 2.2 AA requirements and verify manually.",
            "reference_url": "https://www.w3.org/WAI/WCAG22/quickref/",
        },
    )


def build_suggested_fix(rule_id: str, snippet: str, measured: dict | None = None) -> str | None:
    """Return a deterministic template before/after code fix (no AI)."""
    m = measured or {}
    if rule_id == "image-alt":
        if snippet.endswith("/>"):
            return snippet[:-2].rstrip() + ' alt="Describe this image" />'
        if snippet.endswith(">"):
            return snippet[:-1].rstrip() + ' alt="Describe this image">'
        return '<img src="..." alt="Describe this image">'
    if rule_id == "input-image-alt":
        return snippet[:-1].rstrip() + ' alt="Submit">' if snippet.endswith(">") else None
    if rule_id == "role-img-alt":
        return snippet.replace(">", ' aria-label="Describe graphic">', 1)
    if rule_id == "svg-img-alt":
        return snippet.replace(">", ' aria-label="Describe icon"><title>Describe icon</title>', 1)
    if rule_id == "suspicious-alt-text":
        return re.sub(r'alt="[^"]*"', 'alt="Describe what the image shows (or alt=\"\" if decorative)"', snippet, count=1)
    if rule_id in ("label", "placeholder-as-label"):
        id_match = re.search(r'id="([^"]+)"', snippet)
        field_id = id_match.group(1) if id_match else "field-id"
        label_guess = field_id.replace("-", " ").replace("_", " ").title()
        if "id=" not in snippet and snippet.startswith("<input"):
            updated = snippet.replace("<input", f'<input id="{field_id}"', 1)
        else:
            updated = snippet
        return f'<label for="{field_id}">{label_guess}</label>\n{updated}'
    if rule_id == "select-name":
        id_match = re.search(r'id="([^"]+)"', snippet)
        field_id = id_match.group(1) if id_match else "select-id"
        return f'<label for="{field_id}">Choose an option</label>\n{snippet}'
    if rule_id == "color-contrast":
        suggested_fg = m.get("suggested_fg")
        if suggested_fg and "ratio_with_suggestion" in m:
            ratio_after = m["ratio_with_suggestion"]
            return (
                f"/* Replace foreground with {suggested_fg} ({ratio_after}:1 contrast) */\n"
                + re.sub(r"color\s*:\s*[^;\"]+", f"color: {suggested_fg}", snippet)
            )
        # SRS FR-40: Do not offer a single-snippet contrast fix without computed ratios
        return None
    if rule_id in ("html-has-lang", "html-lang-valid"):
        return '<html lang="en">'
    if rule_id == "document-title":
        return "<head>\n  <title>Descriptive Page Title — Site Name</title>\n</head>"
    if rule_id == "heading-order":
        expected = m.get("expected_level", 3)
        current = m.get("level", 4)
        return re.sub(rf"</?h{current}\b", lambda match: match.group(0).replace(f"h{current}", f"h{expected}"), snippet, flags=re.IGNORECASE)
    if rule_id == "page-has-heading-one":
        return "<h1>Main page heading</h1>"
    if rule_id == "empty-heading":
        return re.sub(r">\s*</", ">Section heading</", snippet)
    if rule_id == "button-name":
        return snippet.replace(">", ' aria-label="Describe button action">', 1)
    if rule_id == "input-button-name":
        return snippet[:-1].rstrip() + ' value="Submit">' if snippet.endswith(">") else None
    if rule_id == "link-name":
        return snippet.replace(">", ' aria-label="Describe link destination">', 1)
    if rule_id == "meta-viewport":
        return '<meta name="viewport" content="width=device-width, initial-scale=1">'
    if rule_id == "duplicate-id-aria":
        return '<!-- Ensure every id="..." attribute is unique in the document -->\n' + snippet
    return None
