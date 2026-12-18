"""Static HTML inspector using BeautifulSoup, lxml, and tinycss2 (never executes scripts)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

import tinycss2
from bs4 import BeautifulSoup, Comment, Tag

from provguard.core.types import DocumentType
from provguard.inspectors._contrast import classify_contrast, parse_css_color
from provguard.inspectors.models import (
    InspectionReport,
    Segment,
    SourceLocation,
    VisibilityStatus,
)
from provguard.provenance.labels import RepresentationFlag

HTML_LIMITATIONS: tuple[str, ...] = (
    "Never executes JavaScript; dynamically injected DOM mutations are not observed.",
    "Never fetches external CSS stylesheets (<link>) or remote tracking/script resources.",
    "Complex CSS media queries, sibling combinators, and JS-driven overlaps are out of scope.",
    "Cannot detect steganography in inline base64-encoded images.",
)

_NON_RENDERED_TAGS = frozenset({"script", "noscript", "template"})
_METADATA_TAGS = frozenset({"head", "title", "meta", "link", "style"})
_INSPECTED_ATTRS = ("title", "alt", "aria-label", "placeholder")
_OFFSCREEN_RE = re.compile(r"^-?\d+(?:\.\d+)?(?:px|em|rem|%)?$")
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s/]+", re.IGNORECASE)


def _parse_declarations(css_text: str) -> dict[str, str]:
    decls: dict[str, str] = {}
    parsed = tinycss2.parse_declaration_list(css_text, skip_comments=True, skip_whitespace=True)
    for item in parsed:
        if item.type == "declaration":
            val = tinycss2.serialize(item.value).strip().lower()
            decls[item.lower_name] = val
    return decls


def _extract_stylesheet_rules(soup: BeautifulSoup) -> dict[str, dict[str, str]]:
    rules: dict[str, dict[str, str]] = {}
    for style_tag in soup.find_all("style"):
        css_text = style_tag.get_text() or ""
        if not css_text.strip():
            continue
        parsed_rules = tinycss2.parse_stylesheet(css_text, skip_comments=True, skip_whitespace=True)
        for rule in parsed_rules:
            if rule.type != "qualified-rule":
                continue
            prelude = tinycss2.serialize(rule.prelude).strip()
            content = tinycss2.serialize(rule.content)
            decls = _parse_declarations(content)
            for selector in prelude.split(","):
                sel = selector.strip().lower()
                if sel:
                    merged = dict(rules.get(sel, {}))
                    merged.update(decls)
                    rules[sel] = merged
    return rules


def _compute_element_styles(
    tag: Tag,
    stylesheet_rules: dict[str, dict[str, str]],
    inherited: dict[str, str],
) -> dict[str, str]:
    computed = dict(inherited)
    tag_name = tag.name.lower()
    if tag_name in stylesheet_rules:
        computed.update(stylesheet_rules[tag_name])

    classes = tag.get("class")
    if isinstance(classes, list):
        for cls_name in classes:
            sel = f".{str(cls_name).lower()}"
            if sel in stylesheet_rules:
                computed.update(stylesheet_rules[sel])
            tag_cls = f"{tag_name}{sel}"
            if tag_cls in stylesheet_rules:
                computed.update(stylesheet_rules[tag_cls])

    elem_id = tag.get("id")
    if isinstance(elem_id, str) and elem_id:
        sel = f"#{elem_id.lower()}"
        if sel in stylesheet_rules:
            computed.update(stylesheet_rules[sel])

    inline_style = tag.get("style")
    if isinstance(inline_style, str) and inline_style.strip():
        computed.update(_parse_declarations(inline_style))

    return computed


def _parse_px(val: str | None) -> float | None:
    if not val:
        return None
    cleaned = val.strip().lower()
    if cleaned == "0":
        return 0.0
    if cleaned.endswith("px") and _OFFSCREEN_RE.match(cleaned):
        try:
            return float(cleaned[:-2])
        except ValueError:
            return None
    return None


def _evaluate_hidden_state(
    tag: Tag, styles: dict[str, str]
) -> tuple[VisibilityStatus, frozenset[RepresentationFlag], str | None]:
    flags: set[RepresentationFlag] = set()
    reasons: list[str] = []

    if tag.has_attr("hidden"):
        flags.add(RepresentationFlag.HIDDEN)
        reasons.append("html_hidden_attr")
    if str(tag.get("aria-hidden", "")).lower() == "true":
        flags.add(RepresentationFlag.HIDDEN)
        reasons.append("aria_hidden")
    if tag.name.lower() == "input" and str(tag.get("type", "")).lower() == "hidden":
        flags.add(RepresentationFlag.HIDDEN)
        reasons.append("input_type_hidden")

    if styles.get("display") == "none":
        flags.add(RepresentationFlag.HIDDEN)
        reasons.append("display:none")
    if styles.get("visibility") in ("hidden", "collapse"):
        flags.add(RepresentationFlag.HIDDEN)
        reasons.append(f"visibility:{styles['visibility']}")

    opacity_raw = styles.get("opacity")
    if opacity_raw is not None:
        try:
            opacity = float(opacity_raw)
            if opacity <= 0.05:
                flags.add(RepresentationFlag.HIDDEN)
                reasons.append(f"opacity:{opacity}")
            elif opacity < 0.25:
                flags.add(RepresentationFlag.LOW_CONTRAST)
                reasons.append(f"opacity:{opacity}")
        except ValueError:
            pass

    font_px = _parse_px(styles.get("font-size"))
    if font_px is not None and font_px <= 1.5:
        flags.add(RepresentationFlag.HIDDEN)
        reasons.append(f"font-size:{font_px}px")

    for pos_prop in ("left", "top", "text-indent"):
        px_val = _parse_px(styles.get(pos_prop))
        if px_val is not None and px_val <= -500.0:
            flags.add(RepresentationFlag.OFFPAGE)
            flags.add(RepresentationFlag.HIDDEN)
            reasons.append(f"{pos_prop}:{px_val}px")

    clip_val = styles.get("clip", "")
    if "rect(0" in clip_val.replace(" ", ""):
        flags.add(RepresentationFlag.OFFPAGE)
        flags.add(RepresentationFlag.HIDDEN)
        reasons.append("clip:rect(0)")

    fg_rgb, fg_alpha = parse_css_color(styles.get("color", "rgb(0,0,0)"))
    bg_rgb, bg_alpha = parse_css_color(styles.get("background-color", "#ffffff"))
    if fg_alpha <= 0.05:
        flags.add(RepresentationFlag.HIDDEN)
        flags.add(RepresentationFlag.LOW_CONTRAST)
        reasons.append("transparent_text_color")
    elif fg_rgb is not None:
        effective_bg = bg_rgb if (bg_rgb is not None and bg_alpha > 0.1) else (255, 255, 255)
        ratio, contrast_flags = classify_contrast(fg_rgb, effective_bg)
        if contrast_flags:
            flags.update(contrast_flags)
            reasons.append(f"contrast:{ratio:.2f}")

    if RepresentationFlag.OFFPAGE in flags:
        return VisibilityStatus.OFFPAGE, frozenset(flags), ",".join(reasons)
    if RepresentationFlag.HIDDEN in flags:
        return VisibilityStatus.HIDDEN, frozenset(flags), ",".join(reasons)
    if RepresentationFlag.LOW_CONTRAST in flags:
        return VisibilityStatus.LOW_CONTRAST, frozenset(flags), ",".join(reasons)
    return VisibilityStatus.VISIBLE, frozenset(), None


def _dom_path_for(tag: Tag, parent_path: str, sibling_index: int) -> str:
    segment = tag.name.lower()
    if tag.get("id"):
        segment += f"#{tag.get('id')}"
    else:
        segment += f":nth-of-type({sibling_index})"
    return f"{parent_path} > {segment}" if parent_path else segment


class HTMLInspector:
    """Inspects HTML DOM paths, comments, attributes, and computed CSS hidden states."""

    file_type: DocumentType = DocumentType.HTML

    def limitations(self) -> list[str]:
        """Return explicit coverage limitations of the static HTML inspector."""
        return list(HTML_LIMITATIONS)

    def inspect(
        self,
        data: bytes,
        *,
        document_id: str,
        max_pages: int = 100,
    ) -> InspectionReport:
        """Inspect HTML bytes statically without executing scripts."""
        del max_pages
        text = data.decode("utf-8", errors="replace")
        soup = BeautifulSoup(text, "lxml")
        stylesheet_rules = _extract_stylesheet_rules(soup)

        segments: list[Segment] = []
        seg_index = 0
        hidden_count = 0
        comment_count = 0

        def next_id() -> str:
            nonlocal seg_index
            seg_index += 1
            return f"{document_id}:html-{seg_index:04d}"

        def walk(
            node: Tag, parent_path: str, inherited_styles: dict[str, str], sib_idx: int
        ) -> None:
            nonlocal hidden_count, comment_count
            dom_path = _dom_path_for(node, parent_path, sib_idx)
            tag_name = node.name.lower()
            styles = _compute_element_styles(node, stylesheet_rules, inherited_styles)

            if tag_name in _METADATA_TAGS:
                if tag_name == "title":
                    title_text = (node.get_text() or "").strip()
                    if title_text:
                        segments.append(
                            Segment(
                                segment_id=next_id(),
                                document_id=document_id,
                                kind="html_metadata",
                                text=title_text,
                                location=SourceLocation(
                                    file_type=DocumentType.HTML, dom_path=dom_path
                                ),
                                visibility=VisibilityStatus.METADATA,
                                flags=frozenset(),
                                attributes={"tag": tag_name},
                            )
                        )
                elif tag_name == "head":
                    child_counts: dict[str, int] = {}
                    for child in node.children:
                        if isinstance(child, Tag):
                            cname = child.name.lower()
                            child_counts[cname] = child_counts.get(cname, 0) + 1
                            walk(child, dom_path, inherited_styles, child_counts[cname])
                return

            if tag_name in _NON_RENDERED_TAGS:
                raw_inner = (node.string or node.get_text() or "").strip()
                if raw_inner:
                    hidden_count += 1
                    segments.append(
                        Segment(
                            segment_id=next_id(),
                            document_id=document_id,
                            kind=f"html_{tag_name}",
                            text=raw_inner,
                            location=SourceLocation(file_type=DocumentType.HTML, dom_path=dom_path),
                            visibility=VisibilityStatus.HIDDEN,
                            flags=frozenset({RepresentationFlag.HIDDEN}),
                            attributes={
                                "tag": tag_name,
                                "hidden_reason": f"non_rendered_{tag_name}",
                            },
                        )
                    )
                return

            visibility, flags, reason = _evaluate_hidden_state(node, styles)

            # Inspect text-bearing attributes and hidden input values
            if tag_name == "input" and str(node.get("type", "")).lower() == "hidden":
                hidden_val = str(node.get("value", "") or "").strip()
                if hidden_val:
                    hidden_count += 1
                    segments.append(
                        Segment(
                            segment_id=next_id(),
                            document_id=document_id,
                            kind="html_attribute",
                            text=hidden_val,
                            location=SourceLocation(file_type=DocumentType.HTML, dom_path=dom_path),
                            visibility=VisibilityStatus.HIDDEN,
                            flags=frozenset({RepresentationFlag.HIDDEN}),
                            attributes={"attribute": "value", "tag": "input"},
                        )
                    )

            for attr_name in _INSPECTED_ATTRS:
                attr_val = node.get(attr_name)
                if isinstance(attr_val, str) and attr_val.strip():
                    segments.append(
                        Segment(
                            segment_id=next_id(),
                            document_id=document_id,
                            kind="html_attribute",
                            text=attr_val.strip(),
                            location=SourceLocation(file_type=DocumentType.HTML, dom_path=dom_path),
                            visibility=VisibilityStatus.HIDDEN,
                            flags=frozenset({RepresentationFlag.HIDDEN}),
                            attributes={"attribute": attr_name, "tag": tag_name},
                        )
                    )

            if tag_name == "a" and isinstance(node.get("href"), str):
                href = str(node["href"]).strip()
                anchor_text = node.get_text(" ", strip=True)
                url_match = _URL_IN_TEXT_RE.search(anchor_text)
                link_flags = set(flags)
                if url_match:
                    displayed_host = urlparse(url_match.group(0)).netloc.lower()
                    actual_host = urlparse(href).netloc.lower()
                    if displayed_host and actual_host and displayed_host != actual_host:
                        link_flags.add(RepresentationFlag.CONFLICTING_REPRESENTATIONS)
                if href:
                    segments.append(
                        Segment(
                            segment_id=next_id(),
                            document_id=document_id,
                            kind="html_attribute",
                            text=f"{anchor_text} -> {href}".strip(),
                            location=SourceLocation(file_type=DocumentType.HTML, dom_path=dom_path),
                            visibility=(
                                visibility
                                if visibility != VisibilityStatus.VISIBLE
                                else VisibilityStatus.ANNOTATION
                            ),
                            flags=frozenset(link_flags),
                            attributes={"attribute": "href", "href": href},
                        )
                    )

            # Inherit color/visibility/display down the tree
            next_inherited = {
                k: v
                for k, v in styles.items()
                if k
                in ("color", "background-color", "visibility", "display", "opacity", "font-size")
            }

            tag_counts: dict[str, int] = {}
            for child in node.children:
                if isinstance(child, Comment):
                    comment_text = str(child).strip()
                    if comment_text:
                        comment_count += 1
                        hidden_count += 1
                        segments.append(
                            Segment(
                                segment_id=next_id(),
                                document_id=document_id,
                                kind="html_comment",
                                text=comment_text,
                                location=SourceLocation(
                                    file_type=DocumentType.HTML,
                                    dom_path=f"{dom_path} > #comment",
                                ),
                                visibility=VisibilityStatus.HIDDEN,
                                flags=frozenset({RepresentationFlag.HIDDEN}),
                                attributes={"hidden_reason": "html_comment"},
                            )
                        )
                elif isinstance(child, Tag):
                    cname = child.name.lower()
                    tag_counts[cname] = tag_counts.get(cname, 0) + 1
                    walk(child, dom_path, next_inherited, tag_counts[cname])
                else:
                    raw_text = str(child).strip()
                    if raw_text:
                        if visibility != VisibilityStatus.VISIBLE:
                            hidden_count += 1
                        attrs: dict[str, Any] = {"tag": tag_name}
                        if reason:
                            attrs["hidden_reason"] = reason
                        segments.append(
                            Segment(
                                segment_id=next_id(),
                                document_id=document_id,
                                kind="dom_text",
                                text=raw_text,
                                location=SourceLocation(
                                    file_type=DocumentType.HTML, dom_path=dom_path
                                ),
                                visibility=visibility,
                                flags=flags,
                                attributes=attrs,
                            )
                        )

        root_tag = soup.find("html")
        if isinstance(root_tag, Tag):
            walk(root_tag, "", {}, 1)
        else:
            top_counts: dict[str, int] = {}
            for child in soup.children:
                if isinstance(child, Comment):
                    comment_text = str(child).strip()
                    if comment_text:
                        comment_count += 1
                        hidden_count += 1
                        segments.append(
                            Segment(
                                segment_id=next_id(),
                                document_id=document_id,
                                kind="html_comment",
                                text=comment_text,
                                location=SourceLocation(
                                    file_type=DocumentType.HTML, dom_path="#comment"
                                ),
                                visibility=VisibilityStatus.HIDDEN,
                                flags=frozenset({RepresentationFlag.HIDDEN}),
                            )
                        )
                elif isinstance(child, Tag):
                    cname = child.name.lower()
                    top_counts[cname] = top_counts.get(cname, 0) + 1
                    walk(child, "", {}, top_counts[cname])
                else:
                    raw_text = str(child).strip()
                    if raw_text:
                        segments.append(
                            Segment(
                                segment_id=next_id(),
                                document_id=document_id,
                                kind="dom_text",
                                text=raw_text,
                                location=SourceLocation(
                                    file_type=DocumentType.HTML, dom_path="#root"
                                ),
                                visibility=VisibilityStatus.VISIBLE,
                            )
                        )

        return InspectionReport(
            document_id=document_id,
            file_type=DocumentType.HTML,
            segments=segments,
            limitations=self.limitations(),
            stats={
                "segment_count": len(segments),
                "hidden_segment_count": hidden_count,
                "comment_count": comment_count,
            },
        )
