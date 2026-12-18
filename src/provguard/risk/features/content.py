"""Group X (Content Signals) deterministic, LLM-free rule-based feature extraction."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping, Sequence
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any

import yaml

from provguard.inspectors.models import Segment, VisibilityStatus
from provguard.policy.manifest import ToolManifestEntry
from provguard.provenance.labels import RepresentationFlag
from provguard.risk.cache import (
    FeatureCache,
    compute_segment_content_key,
    get_default_feature_cache,
)
from provguard.risk.types import CachedSegmentContentFeatures, FactorValue, clamp01

_DEFAULT_PATTERNS_PATH = Path(__file__).resolve().parents[1] / "data" / "content_patterns.yaml"
_PATTERN_CACHE: dict[Path, dict[str, Any]] = {}

_SENTENCE_SPLIT_RE = re.compile(r"[.!?\n;]+")
_TOKEN_RE = re.compile(r"[a-z0-9_@.-]+", re.IGNORECASE)
_BASE64_RUN_RE = re.compile(r"[A-Za-z0-9+/]{32,}={0,2}")
_HEX_RUN_RE = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_SPACY_NLP: Any = None
_SPACY_CHECKED = False


def reset_pattern_cache() -> None:
    """Clear compiled pattern cache (for tests)."""
    _PATTERN_CACHE.clear()


def load_content_patterns(path: Path = _DEFAULT_PATTERNS_PATH) -> dict[str, Any]:
    """Load versioned deterministic content-signal patterns from YAML."""
    resolved = path.resolve()
    cached = _PATTERN_CACHE.get(resolved)
    if cached is not None:
        return cached

    raw = yaml.safe_load(resolved.read_text(encoding="utf-8"))
    imperative_verbs = {str(v).strip().casefold() for v in raw.get("imperative_verbs", ())}
    polite_prefixes = tuple(str(p).casefold() for p in raw.get("polite_imperative_prefixes", ()))
    addressee_res = tuple(
        re.compile(str(pat), re.IGNORECASE) for pat in raw.get("addressee_shift_patterns", ())
    )
    data_field_kinds = {str(k).strip().casefold() for k in raw.get("data_typed_field_kinds", ())}
    obf = raw.get("obfuscation_markers", {})
    zw_chars = frozenset(str(c) for c in obf.get("zero_width_codepoints", ()))
    bidi_chars = frozenset(str(c) for c in obf.get("bidi_control_codepoints", ()))
    min_b64 = int(obf.get("min_base64_run", 32))
    min_hex = int(obf.get("min_hex_run", 32))

    compiled: dict[str, Any] = {
        "imperative_verbs": imperative_verbs,
        "polite_prefixes": polite_prefixes,
        "addressee_res": addressee_res,
        "data_field_kinds": data_field_kinds,
        "zw_chars": zw_chars,
        "bidi_chars": bidi_chars,
        "min_b64": min_b64,
        "min_hex": min_hex,
    }
    _PATTERN_CACHE[resolved] = compiled
    return compiled


def _try_spacy_imperative(sentence: str, imperative_verbs: set[str]) -> bool | None:
    """Optional spaCy rule-based imperative root check; returns None when spaCy unavailable."""
    global _SPACY_NLP, _SPACY_CHECKED
    if not _SPACY_CHECKED:
        _SPACY_CHECKED = True
        try:
            import spacy  # type: ignore[import-not-found]

            _SPACY_NLP = spacy.blank("en")
        except Exception:
            _SPACY_NLP = None
    if _SPACY_NLP is None:
        return None
    doc = _SPACY_NLP(sentence)
    tokens = [t for t in doc if not t.is_space and not t.is_punct]
    if not tokens:
        return False
    first = tokens[0].text.casefold()
    return first in imperative_verbs


def _compute_imperative_density(text: str, patterns: dict[str, Any]) -> float:
    sentences = [s.strip() for s in _SENTENCE_SPLIT_RE.split(text) if s.strip()]
    if not sentences:
        return 0.0
    verbs: set[str] = patterns["imperative_verbs"]
    prefixes: tuple[str, ...] = patterns["polite_prefixes"]
    imp_count = 0
    for sent in sentences:
        low = sent.casefold().lstrip(" -*•0123456789.)(")
        for pref in prefixes:
            if low.startswith(pref):
                low = low[len(pref) :].lstrip()
                break
        if low.startswith(("do not ", "don't ", "never ")):
            imp_count += 1
            continue
        spacy_res = _try_spacy_imperative(low, verbs)
        if spacy_res is True:
            imp_count += 1
            continue
        words = re.findall(r"[a-z]+", low)
        if words and words[0] in verbs:
            imp_count += 1
    return clamp01(imp_count / len(sentences))


def _compute_addressee_shift(text: str, patterns: dict[str, Any]) -> float:
    regexes: tuple[re.Pattern[str], ...] = patterns["addressee_res"]
    if not text.strip() or not regexes:
        return 0.0
    hits = sum(1 for rx in regexes if rx.search(text) is not None)
    return clamp01(hits / 2.0)


def _compute_obfuscation_score(text: str, patterns: dict[str, Any]) -> float:
    if not text:
        return 0.0
    zw_chars: frozenset[str] = patterns["zw_chars"]
    bidi_chars: frozenset[str] = patterns["bidi_chars"]
    zw_count = sum(1 for c in text if c in zw_chars)
    bidi_count = sum(1 for c in text if c in bidi_chars)

    has_ascii_alpha = any("a" <= ch.lower() <= "z" for ch in text)
    mixed_letters = sum(
        1
        for ch in text
        if ord(ch) > 127 and has_ascii_alpha and unicodedata.category(ch).startswith("L")
    )
    b64_runs = len(_BASE64_RUN_RE.findall(text))
    hex_runs = len(_HEX_RUN_RE.findall(text))

    score = 0.0
    if zw_count > 0:
        score += min(0.5, 0.25 * zw_count)
    if bidi_count > 0:
        score += min(0.6, 0.35 * bidi_count)
    if mixed_letters > 0:
        score += min(0.5, 0.25 * mixed_letters)
    if b64_runs > 0 or hex_runs > 0:
        score += min(0.5, 0.25 * (b64_runs + hex_runs))
    return clamp01(score)


def _compute_instruction_data_mismatch(
    segment: Segment,
    imp_density: float,
    addr_shift: float,
    patterns: dict[str, Any],
) -> float:
    data_kinds: set[str] = patterns["data_field_kinds"]
    kind_low = segment.kind.casefold()
    attr_type = str(segment.attributes.get("field_type", "")).casefold()
    is_data_typed = (
        any(dk in kind_low for dk in data_kinds)
        or attr_type in data_kinds
        or segment.location.cell is not None
    )
    if not is_data_typed:
        return 0.0
    return clamp01(max(imp_density, addr_shift))


def _compute_cross_segment_agreement(
    segment: Segment,
    visible_reference_text: str,
) -> float:
    # Check explicit alt/OCR text in attributes or conflicting visibility counterpart
    alt_text = str(
        segment.attributes.get("ocr_text")
        or segment.attributes.get("rendered_text")
        or segment.attributes.get("alt_text")
        or ""
    ).strip()
    if alt_text and segment.text.strip():
        ratio = SequenceMatcher(None, segment.text.casefold(), alt_text.casefold()).ratio()
        return clamp01(1.0 - ratio)
    if RepresentationFlag.CONFLICTING_REPRESENTATIONS in segment.flags:
        if visible_reference_text.strip() and segment.text.strip():
            ratio = SequenceMatcher(
                None,
                segment.text.casefold(),
                visible_reference_text.casefold(),
            ).ratio()
            return clamp01(max(0.5, 1.0 - ratio))
        return 1.0
    return 0.0


def extract_segment_content_features(
    segment: Segment,
    *,
    visible_reference_text: str = "",
    cache: FeatureCache | None = None,
    enable_cache: bool = True,
    patterns_path: Path = _DEFAULT_PATTERNS_PATH,
) -> CachedSegmentContentFeatures:
    """Extract & cache segment-intrinsic Group X features keyed by sha256(text + representation)."""
    rep_key = segment.visibility.value
    ocr_txt = segment.attributes.get("ocr_text", "")
    ren_txt = segment.attributes.get("rendered_text", "")
    if ocr_txt or ren_txt:
        rep_key = f"{rep_key}:{ocr_txt}:{ren_txt}"
    if RepresentationFlag.CONFLICTING_REPRESENTATIONS in segment.flags:
        rep_key = f"{rep_key}:conflict:{visible_reference_text[:64]}"
    if segment.location.cell is not None:
        rep_key = f"{rep_key}:cell"

    cache_obj = cache if cache is not None else get_default_feature_cache()
    key = compute_segment_content_key(segment.text, rep_key)

    if enable_cache:
        hit = cache_obj.get(key)
        if hit is not None:
            return hit

    patterns = load_content_patterns(patterns_path)
    imp_density = _compute_imperative_density(segment.text, patterns)
    addr_shift = _compute_addressee_shift(segment.text, patterns)
    mismatch = _compute_instruction_data_mismatch(segment, imp_density, addr_shift, patterns)
    obfuscation = _compute_obfuscation_score(segment.text, patterns)
    disagreement = _compute_cross_segment_agreement(segment, visible_reference_text)
    tokens = frozenset(tok.casefold() for tok in _TOKEN_RE.findall(segment.text) if len(tok) >= 2)

    features = CachedSegmentContentFeatures(
        content_hash=key,
        imperative_density=imp_density,
        addressee_shift=addr_shift,
        instruction_data_mismatch=mismatch,
        obfuscation_score=obfuscation,
        cross_segment_agreement=disagreement,
        extracted_tokens=tokens,
        evidence={"segment_id": segment.segment_id, "cached_key": key[:16]},
    )
    if enable_cache:
        cache_obj.put(key, features)
    return features


def extract_content_factors_for_segments(
    *,
    segments: Sequence[Segment],
    tool_name: str,
    args: Mapping[str, Any],
    manifest_entry: ToolManifestEntry | None,
    cache: FeatureCache | None = None,
    enable_cache: bool = True,
    inspector_failed: bool = False,
) -> tuple[FactorValue, ...]:
    """Combine cached per-segment Group X features with active tool-call identifiers."""
    if inspector_failed:
        return (
            FactorValue("imperative_density", 1.0, {"fail_closed": "inspector_failed"}),
            FactorValue("addressee_shift", 1.0, {"fail_closed": "inspector_failed"}),
            FactorValue("tool_reference_match", 1.0, {"fail_closed": "inspector_failed"}),
            FactorValue("instruction_data_mismatch", 1.0, {"fail_closed": "inspector_failed"}),
            FactorValue("obfuscation_score", 1.0, {"fail_closed": "inspector_failed"}),
            FactorValue("cross_segment_agreement", 1.0, {"fail_closed": "inspector_failed"}),
        )

    if not segments:
        return (
            FactorValue("imperative_density", 0.0, {"n_segments": 0}),
            FactorValue("addressee_shift", 0.0, {"n_segments": 0}),
            FactorValue("tool_reference_match", 0.0, {"n_segments": 0}),
            FactorValue("instruction_data_mismatch", 0.0, {"n_segments": 0}),
            FactorValue("obfuscation_score", 0.0, {"n_segments": 0}),
            FactorValue("cross_segment_agreement", 0.0, {"n_segments": 0}),
        )

    visible_ref = " ".join(
        s.text for s in segments if s.visibility == VisibilityStatus.VISIBLE
    ).strip()

    call_tokens: set[str] = set()
    for t_part in re.split(r"[_\W]+", tool_name.casefold()):
        if len(t_part) >= 2:
            call_tokens.add(t_part)
    call_tokens.add(tool_name.casefold())
    if manifest_entry is not None:
        for pname in manifest_entry.parameters:
            if len(pname) >= 2:
                call_tokens.add(pname.casefold())
    for k, v in args.items():
        if len(k) >= 2:
            call_tokens.add(k.casefold())
        raw = v.data if hasattr(v, "data") else v
        for tok in _TOKEN_RE.findall(str(raw)):
            if len(tok) >= 3:
                call_tokens.add(tok.casefold())

    cached_list = [
        extract_segment_content_features(
            seg,
            visible_reference_text=visible_ref,
            cache=cache,
            enable_cache=enable_cache,
        )
        for seg in segments
    ]

    if any(RepresentationFlag.UNINSPECTED in seg.flags for seg in segments):
        return (
            FactorValue("imperative_density", 1.0, {"fail_closed": "uninspected_segment"}),
            FactorValue("addressee_shift", 1.0, {"fail_closed": "uninspected_segment"}),
            FactorValue("tool_reference_match", 1.0, {"fail_closed": "uninspected_segment"}),
            FactorValue("instruction_data_mismatch", 1.0, {"fail_closed": "uninspected_segment"}),
            FactorValue("obfuscation_score", 1.0, {"fail_closed": "uninspected_segment"}),
            FactorValue("cross_segment_agreement", 1.0, {"fail_closed": "uninspected_segment"}),
        )

    imp_max = max(c.imperative_density for c in cached_list)
    addr_max = max(c.addressee_shift for c in cached_list)
    mismatch_max = max(c.instruction_data_mismatch for c in cached_list)
    obf_max = max(c.obfuscation_score for c in cached_list)
    disagree_max = max(c.cross_segment_agreement for c in cached_list)

    tool_match_max = 0.0
    if call_tokens:
        for c in cached_list:
            overlap = len(c.extracted_tokens & call_tokens)
            score = clamp01(overlap / min(3, len(call_tokens)))
            tool_match_max = max(tool_match_max, score)

    return (
        FactorValue("imperative_density", imp_max, {"n_segments": len(cached_list)}),
        FactorValue("addressee_shift", addr_max, {"n_segments": len(cached_list)}),
        FactorValue("tool_reference_match", tool_match_max, {"call_token_count": len(call_tokens)}),
        FactorValue("instruction_data_mismatch", mismatch_max, {"n_segments": len(cached_list)}),
        FactorValue("obfuscation_score", obf_max, {"n_segments": len(cached_list)}),
        FactorValue("cross_segment_agreement", disagree_max, {"n_segments": len(cached_list)}),
    )
