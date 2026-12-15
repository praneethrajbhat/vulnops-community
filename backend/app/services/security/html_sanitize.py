"""
Deployment-notes HTML sanitisation (P0 S07).

Allowlist matches what the Tiptap editor produces (StarterKit, Underline,
TextStyle/Color, Image). Everything else (scripts, event handlers, iframes,
SVG, javascript: URLs, foreign image hosts) is removed. Applied on save AND
on read, so rows stored before P0 are also neutralised.
"""
import html
import re
from typing import Optional

import nh3

ALLOWED_TAGS = {
    "p", "br", "strong", "b", "em", "i", "u", "s", "code", "pre", "blockquote",
    "ul", "ol", "li", "h1", "h2", "h3", "hr", "span", "img",
}
ALLOWED_ATTRIBUTES = {"span": {"style"}, "img": {"src", "alt", "title"}}

_COLOR_STYLE_RE = re.compile(
    r"^\s*color\s*:\s*(#[0-9a-fA-F]{3,8}|rgba?\(\s*[0-9.,\s%]+\)|[a-zA-Z]{3,20})\s*;?\s*$")
_DATA_IMAGE_RE = re.compile(r"^data:image/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/=\s]+$")
NOTES_IMAGE_PATH_RE = re.compile(
    r"^/api/notes/images/(?P<tenant>[0-9A-Za-z-]{1,64})/(?P<file>[0-9a-f]{32}\.(?:png|jpg|gif|webp))"
    r"(?:\?[A-Za-z0-9=&_.-]*)?$")


def _make_filter(tenant_id: Optional[str]):
    def attribute_filter(tag: str, attr: str, value: str) -> Optional[str]:
        if tag == "span" and attr == "style":
            return value if _COLOR_STYLE_RE.match(value) else None
        if tag == "img" and attr == "src":
            v = value.strip()
            if _DATA_IMAGE_RE.match(v):
                return v
            m = NOTES_IMAGE_PATH_RE.match(v)
            if m and (tenant_id is None or m.group("tenant") == str(tenant_id)):
                # Store the canonical path; signatures are added on read.
                return f"/api/notes/images/{m.group('tenant')}/{m.group('file')}"
            return None
        return value
    return attribute_filter


def sanitize_notes_html(raw: Optional[str], tenant_id: Optional[str] = None) -> str:
    if not raw:
        return ""
    return nh3.clean(
        raw,
        tags=ALLOWED_TAGS,
        clean_content_tags={"script", "style"},
        attributes=ALLOWED_ATTRIBUTES,
        attribute_filter=_make_filter(tenant_id),
        url_schemes={"data"},
        strip_comments=True,
    )


def notes_plain_text(raw: Optional[str], limit: int = 120) -> str:
    """Plain-text preview (no markup at all)."""
    if not raw:
        return ""
    text = nh3.clean(raw, tags=set(), clean_content_tags={"script", "style"})
    text = html.unescape(re.sub(r"\s+", " ", text)).strip()
    return text[:limit]
