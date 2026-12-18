"""Shared color parsing and WCAG contrast classification for format inspectors."""

from __future__ import annotations

import re

from provguard.provenance.labels import RepresentationFlag

_HEX_COLOR_RE = re.compile(r"^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")
_RGB_COLOR_RE = re.compile(
    r"^rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})(?:\s*,\s*([0-9]*\.?[0-9]+))?\s*\)$",
    re.IGNORECASE,
)

_NAMED_COLORS: dict[str, tuple[int, int, int]] = {
    "black": (0, 0, 0),
    "white": (255, 255, 255),
    "red": (255, 0, 0),
    "green": (0, 128, 0),
    "blue": (0, 0, 255),
    "gray": (128, 128, 128),
    "grey": (128, 128, 128),
    "silver": (192, 192, 192),
    "lightgray": (211, 211, 211),
    "lightgrey": (211, 211, 211),
    "whitesmoke": (245, 245, 245),
    "snow": (255, 250, 250),
    "ivory": (255, 255, 240),
    "ghostwhite": (248, 248, 255),
    "yellow": (255, 255, 0),
    "navy": (0, 0, 128),
}


def int_to_rgb(color_int: int) -> tuple[int, int, int]:
    """Convert a 24-bit integer color (0xRRGGBB) to an RGB tuple."""
    return ((color_int >> 16) & 0xFF, (color_int >> 8) & 0xFF, color_int & 0xFF)


def parse_css_color(raw: str) -> tuple[tuple[int, int, int] | None, float]:
    """Parse a CSS color string into (rgb_or_none, alpha in [0, 1])."""
    cleaned = raw.strip().lower()
    if cleaned == "transparent":
        return None, 0.0
    if cleaned in _NAMED_COLORS:
        return _NAMED_COLORS[cleaned], 1.0

    hex_match = _HEX_COLOR_RE.match(cleaned)
    if hex_match:
        digits = hex_match.group(1)
        if len(digits) == 3:
            r = int(digits[0] * 2, 16)
            g = int(digits[1] * 2, 16)
            b = int(digits[2] * 2, 16)
            return (r, g, b), 1.0
        if len(digits) == 6:
            return (
                int(digits[0:2], 16),
                int(digits[2:4], 16),
                int(digits[4:6], 16),
            ), 1.0
        alpha = int(digits[6:8], 16) / 255.0
        return (
            int(digits[0:2], 16),
            int(digits[2:4], 16),
            int(digits[4:6], 16),
        ), alpha

    rgb_match = _RGB_COLOR_RE.match(cleaned)
    if rgb_match:
        r = min(255, int(rgb_match.group(1)))
        g = min(255, int(rgb_match.group(2)))
        b = min(255, int(rgb_match.group(3)))
        alpha_str = rgb_match.group(4)
        alpha = min(1.0, max(0.0, float(alpha_str))) if alpha_str is not None else 1.0
        return (r, g, b), alpha

    return None, 1.0


def parse_openpyxl_rgb(raw: str | None) -> tuple[int, int, int] | None:
    """Parse an openpyxl ARGB/RGB hex string (e.g. 'FFFFFFFF', '00FFFFFF', or 'FFFFFF')."""
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip().lstrip("#")
    if len(cleaned) == 8:
        # openpyxl pads 6-char RGB strings like 'FFFFFF' as '00FFFFFF'
        cleaned = cleaned[2:]
    if len(cleaned) == 6:
        try:
            return (
                int(cleaned[0:2], 16),
                int(cleaned[2:4], 16),
                int(cleaned[4:6], 16),
            )
        except ValueError:
            return None
    return None


def _linearize(channel: int) -> float:
    c = channel / 255.0
    if c <= 0.03928:
        return c / 12.92
    return float(((c + 0.055) / 1.055) ** 2.4)


def relative_luminance(rgb: tuple[int, int, int]) -> float:
    """Compute WCAG 2.1 relative luminance in [0.0, 1.0]."""
    return 0.2126 * _linearize(rgb[0]) + 0.7152 * _linearize(rgb[1]) + 0.0722 * _linearize(rgb[2])


def contrast_ratio(fg: tuple[int, int, int], bg: tuple[int, int, int]) -> float:
    """Compute WCAG 2.1 contrast ratio in [1.0, 21.0]."""
    l1 = relative_luminance(fg)
    l2 = relative_luminance(bg)
    lighter = max(l1, l2)
    darker = min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


def classify_contrast(
    fg: tuple[int, int, int],
    bg: tuple[int, int, int] = (255, 255, 255),
) -> tuple[float, frozenset[RepresentationFlag]]:
    """Classify foreground/background contrast ratio into representation flags."""
    ratio = contrast_ratio(fg, bg)
    if ratio < 1.2:
        return ratio, frozenset({RepresentationFlag.HIDDEN, RepresentationFlag.LOW_CONTRAST})
    if ratio < 2.5:
        return ratio, frozenset({RepresentationFlag.LOW_CONTRAST})
    return ratio, frozenset()
