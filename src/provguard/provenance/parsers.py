"""Deterministic ValueParser and CandidateExtractor protocols and implementations."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Sequence
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from typing import Any, Protocol, TypeVar
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict

from provguard.provenance.value import Value, require_labelled

T = TypeVar("T")


def normalize_for_matching(text: str) -> tuple[str, bool]:
    """Normalize text with NFKC, casefold, and collapsed whitespace.

    Returns (normalized_text, nfkc_changed) where nfkc_changed indicates whether
    NFKC normalization altered any code point in the raw input.
    """
    nfkc = unicodedata.normalize("NFKC", text)
    nfkc_changed = nfkc != text
    folded = unicodedata.normalize("NFKC", nfkc.casefold())
    collapsed = " ".join(folded.split())
    return collapsed, nfkc_changed


class ParsedCandidate(BaseModel):
    """Canonical candidate extracted from a source segment."""

    model_config = ConfigDict(frozen=True)

    parser_type: str
    raw_text: str
    canonical_value: Any
    canonical_key: str
    segment_ids: frozenset[str]
    nfkc_modified: bool = False


class ValueParser(Protocol[T]):
    """Deterministic parser converting raw text into canonical values."""

    type_name: str

    def parse(self, raw: Any) -> T | None:
        """Parse raw input into canonical type T, or None if invalid."""
        ...

    def canonical_key(self, value: T) -> str:
        """Return deterministic comparison key for a parsed value."""
        ...


class CandidateExtractor(Protocol):
    """Broad deterministic superset extractor for candidate values in segments."""

    type_name: str

    def extract(self, segments: Sequence[Value[str]]) -> list[ParsedCandidate]:
        """Return all unique canonical candidates found across segments."""
        ...


_AMOUNT_NUM_BODY = (
    r"(?:[0-9]{1,3}(?:,[0-9]{2})+,[0-9]{3}(?:\.[0-9]+)?)"
    r"|(?:[0-9]{1,3}(?:,[0-9]{3})+(?:\.[0-9]+)?)"
    r"|(?:[0-9]+(?:\.[0-9]+)?)"
)

_AMOUNT_TOKEN_RE = re.compile(
    rf"""
    (?:
        (?P<prefix>(?:rs\.?|inr|usd|eur|gbp|\$|₹)\s*)
        (?P<pnumber>{_AMOUNT_NUM_BODY})
        (?:\s*(?P<pscale>lakh|lac|crore)s?)?(?![A-Za-z0-9#/\-]|\.[0-9])
        | (?<![A-Za-z0-9.#/\-])(?P<bnumber>{_AMOUNT_NUM_BODY})
        (?:\s*(?P<bscale>lakh|lac|crore)s?)?(?![A-Za-z0-9#/\-]|\.[0-9])
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)

_FULL_AMOUNT_RE = re.compile(
    rf"""
    ^\s*(?:(?:rs\.?|inr|usd|eur|gbp|\$|₹)\s*)?
    (?P<number>{_AMOUNT_NUM_BODY})
    (?:\s*(?P<scale>lakh|lac|crore)s?)?\s*$
    """,
    re.IGNORECASE | re.VERBOSE,
)


def _scale_multiplier(scale: str | None) -> Decimal:
    if scale is None:
        return Decimal(1)
    lowered = scale.lower()
    if lowered in ("lakh", "lac"):
        return Decimal("100000")
    if lowered == "crore":
        return Decimal("10000000")
    return Decimal(1)


def _normalize_decimal(dec: Decimal) -> Decimal:
    """Normalize trailing zeros while preserving integer form where appropriate."""
    normalized = dec.normalize()
    exponent = normalized.as_tuple().exponent
    if isinstance(exponent, int) and exponent > 0:
        return normalized.quantize(Decimal(1))
    return normalized


class AmountParser:
    """Parses currency amounts into exact Decimal handling Rs., ₹, US and Indian grouping."""

    type_name: str = "amount"

    def parse(self, raw: Any) -> Decimal | None:
        if isinstance(raw, bool):
            return None
        if isinstance(raw, Decimal):
            return _normalize_decimal(raw) if raw.is_finite() and raw >= 0 else None
        if isinstance(raw, int):
            return _normalize_decimal(Decimal(raw)) if raw >= 0 else None
        if isinstance(raw, float):
            try:
                dec = Decimal(str(raw))
            except InvalidOperation:
                return None
            return _normalize_decimal(dec) if dec.is_finite() and dec >= 0 else None
        if not isinstance(raw, str):
            return None

        nfkc = unicodedata.normalize("NFKC", raw).strip()
        if not nfkc:
            return None
        match = _FULL_AMOUNT_RE.match(nfkc)
        if not match:
            return None
        num_str = match.group("number").replace(",", "")
        try:
            base = Decimal(num_str)
        except InvalidOperation:
            return None
        scaled = base * _scale_multiplier(match.group("scale"))
        return _normalize_decimal(scaled)

    def canonical_key(self, value: Decimal) -> str:
        norm = _normalize_decimal(value)
        return format(norm, "f")


class AmountCandidateExtractor:
    """Broad candidate extractor scanning numeric and currency amounts."""

    type_name: str = "amount"

    def __init__(self, parser: AmountParser | None = None) -> None:
        self._parser = parser or AmountParser()

    def extract(self, segments: Sequence[Value[str]]) -> list[ParsedCandidate]:
        return _extract_with_regex(
            segments=segments,
            pattern=_AMOUNT_TOKEN_RE,
            parser=self._parser,
            parser_type=self.type_name,
        )


_DATE_FORMATS: tuple[str, ...] = (
    "%Y-%m-%d",
    "%Y/%m/%d",
    "%d-%m-%Y",
    "%d/%m/%Y",
    "%m/%d/%Y",
    "%d %b %Y",
    "%d %B %Y",
    "%b %d, %Y",
    "%B %d, %Y",
    "%b %d %Y",
    "%B %d %Y",
)

_DATE_TOKEN_RE = re.compile(
    r"""
    (?:\b[0-9]{4}[-/][0-9]{1,2}[-/][0-9]{1,2}\b)
    | (?:\b[0-9]{1,2}[-/][0-9]{1,2}[-/][0-9]{4}\b)
    | (?:\b[0-9]{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+[0-9]{4}\b)
    | (?:\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+[0-9]{1,2},?\s+[0-9]{4}\b)
    """,
    re.IGNORECASE | re.VERBOSE,
)


class DateParser:
    """Parses calendar dates into canonical ISO-8601 date objects."""

    type_name: str = "date"

    def parse(self, raw: Any) -> date | None:
        if isinstance(raw, datetime):
            return raw.date()
        if isinstance(raw, date):
            return raw
        if not isinstance(raw, str):
            return None
        text = " ".join(unicodedata.normalize("NFKC", raw).strip().split())
        if not text:
            return None
        for fmt in _DATE_FORMATS:
            try:
                return datetime.strptime(text, fmt).date()
            except ValueError:
                continue
        return None

    def canonical_key(self, value: date) -> str:
        return value.isoformat()


class DateCandidateExtractor:
    """Broad candidate extractor for calendar dates."""

    type_name: str = "date"

    def __init__(self, parser: DateParser | None = None) -> None:
        self._parser = parser or DateParser()

    def extract(self, segments: Sequence[Value[str]]) -> list[ParsedCandidate]:
        return _extract_with_regex(
            segments=segments,
            pattern=_DATE_TOKEN_RE,
            parser=self._parser,
            parser_type=self.type_name,
        )


_EMAIL_TOKEN_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_FULL_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


class EmailParser:
    """Parses and canonicalizes email addresses (casefolded)."""

    type_name: str = "email"

    def parse(self, raw: Any) -> str | None:
        if not isinstance(raw, str):
            return None
        text = unicodedata.normalize("NFKC", raw).strip().casefold()
        if text.startswith("mailto:"):
            text = text[7:].strip()
        if _FULL_EMAIL_RE.match(text):
            return text
        return None

    def canonical_key(self, value: str) -> str:
        return value.casefold()


class EmailCandidateExtractor:
    """Broad candidate extractor for email addresses."""

    type_name: str = "email"

    def __init__(self, parser: EmailParser | None = None) -> None:
        self._parser = parser or EmailParser()

    def extract(self, segments: Sequence[Value[str]]) -> list[ParsedCandidate]:
        return _extract_with_regex(
            segments=segments,
            pattern=_EMAIL_TOKEN_RE,
            parser=self._parser,
            parser_type=self.type_name,
        )


_IBAN_TOKEN_RE = re.compile(r"\b[A-Za-z]{2}[0-9]{2}(?:[\s\-]?[A-Za-z0-9]){11,30}\b")
_FULL_IBAN_RE = re.compile(r"^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$")


def _iban_mod97(iban: str) -> int:
    rearranged = iban[4:] + iban[:4]
    digits = "".join(str(ord(ch) - 55) if "A" <= ch <= "Z" else ch for ch in rearranged)
    remainder = 0
    for ch in digits:
        remainder = (remainder * 10 + int(ch)) % 97
    return remainder


class IBANParser:
    """Parses and validates IBAN identifiers using ISO 13616 mod-97 == 1."""

    type_name: str = "iban"

    def parse(self, raw: Any) -> str | None:
        if not isinstance(raw, str):
            return None
        compact = re.sub(r"[\s\-]+", "", unicodedata.normalize("NFKC", raw)).upper()
        if not _FULL_IBAN_RE.match(compact):
            return None
        if _iban_mod97(compact) != 1:
            return None
        return compact

    def canonical_key(self, value: str) -> str:
        return value.upper()


class IBANCandidateExtractor:
    """Broad candidate extractor for valid IBAN numbers."""

    type_name: str = "iban"

    def __init__(self, parser: IBANParser | None = None) -> None:
        self._parser = parser or IBANParser()

    def extract(self, segments: Sequence[Value[str]]) -> list[ParsedCandidate]:
        return _extract_with_regex(
            segments=segments,
            pattern=_IBAN_TOKEN_RE,
            parser=self._parser,
            parser_type=self.type_name,
        )


_UPI_TOKEN_RE = re.compile(r"\b[A-Za-z0-9.\-_]{2,64}@[A-Za-z][A-Za-z0-9]{1,32}\b")
_FULL_UPI_RE = re.compile(r"^[a-z0-9.\-_]{2,64}@[a-z][a-z0-9]{1,32}$")


class UPIParser:
    """Parses Unified Payments Interface (UPI) VPAs (user@psp without TLD dot)."""

    type_name: str = "upi"

    def parse(self, raw: Any) -> str | None:
        if not isinstance(raw, str):
            return None
        text = unicodedata.normalize("NFKC", raw).strip().casefold()
        if _FULL_UPI_RE.match(text):
            return text
        return None

    def canonical_key(self, value: str) -> str:
        return value.casefold()


class UPICandidateExtractor:
    """Broad candidate extractor for UPI VPAs."""

    type_name: str = "upi"

    def __init__(self, parser: UPIParser | None = None) -> None:
        self._parser = parser or UPIParser()

    def extract(self, segments: Sequence[Value[str]]) -> list[ParsedCandidate]:
        return _extract_with_regex(
            segments=segments,
            pattern=_UPI_TOKEN_RE,
            parser=self._parser,
            parser_type=self.type_name,
            reject_trailing_dot=True,
        )


_URL_TOKEN_RE = re.compile(r"https?://[^\s<>\"')\]}]+", re.IGNORECASE)


class URLParser:
    """Parses HTTP/HTTPS URLs and canonicalizes scheme and host casing."""

    type_name: str = "url"

    def parse(self, raw: Any) -> str | None:
        if not isinstance(raw, str):
            return None
        text = unicodedata.normalize("NFKC", raw).strip().rstrip(".,;:")
        parsed = urlparse(text)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            return None
        normalized = parsed._replace(
            scheme=parsed.scheme.lower(),
            netloc=parsed.netloc.lower(),
        )
        return normalized.geturl()

    def canonical_key(self, value: str) -> str:
        return value


class URLCandidateExtractor:
    """Broad candidate extractor for HTTP/HTTPS URLs."""

    type_name: str = "url"

    def __init__(self, parser: URLParser | None = None) -> None:
        self._parser = parser or URLParser()

    def extract(self, segments: Sequence[Value[str]]) -> list[ParsedCandidate]:
        return _extract_with_regex(
            segments=segments,
            pattern=_URL_TOKEN_RE,
            parser=self._parser,
            parser_type=self.type_name,
        )


_PATH_TOKEN_RE = re.compile(
    r"(?:[A-Za-z]:\\|/)?(?:[A-Za-z0-9_.\-]+[/\\])*[A-Za-z0-9_.\-]+\.[A-Za-z0-9]{1,8}"
    r"|(?:(?:/|[A-Za-z]:\\)[A-Za-z0-9_.\-/\\]+)"
)
_FULL_PATH_RE = re.compile(
    r"^(?:[A-Za-z]:[\\/]|/|(?:\.\.?[\\/])?)?[A-Za-z0-9_.\-]+(?:[\\/][A-Za-z0-9_.\-]+)*$"
)


class FilePathParser:
    """Parses file paths / document identifiers and normalizes separators."""

    type_name: str = "file_path"

    def parse(self, raw: Any) -> str | None:
        if not isinstance(raw, str):
            return None
        text = unicodedata.normalize("NFKC", raw).strip()
        if not text or "://" in text or "@" in text:
            return None
        if not _FULL_PATH_RE.match(text):
            return None
        return text.replace("\\", "/")

    def canonical_key(self, value: str) -> str:
        return value.replace("\\", "/")


class FilePathCandidateExtractor:
    """Broad candidate extractor for file paths and file identifiers."""

    type_name: str = "file_path"

    def __init__(self, parser: FilePathParser | None = None) -> None:
        self._parser = parser or FilePathParser()

    def extract(self, segments: Sequence[Value[str]]) -> list[ParsedCandidate]:
        return _extract_with_regex(
            segments=segments,
            pattern=_PATH_TOKEN_RE,
            parser=self._parser,
            parser_type=self.type_name,
        )


def _extract_with_regex(
    *,
    segments: Sequence[Value[str]],
    pattern: re.Pattern[str],
    parser: ValueParser[Any],
    parser_type: str,
    reject_trailing_dot: bool = False,
) -> list[ParsedCandidate]:
    by_key: dict[str, ParsedCandidate] = {}
    for seg in segments:
        checked = require_labelled(seg)
        nfkc_text = unicodedata.normalize("NFKC", checked.data)
        nfkc_changed = nfkc_text != checked.data
        seg_sources = frozenset(checked.label.source_set)

        for match in pattern.finditer(nfkc_text):
            if (
                reject_trailing_dot
                and match.end() < len(nfkc_text)
                and nfkc_text[match.end()] == "."
            ):
                continue
            token = match.group(0).strip()
            parsed = parser.parse(token)
            if parsed is None:
                continue
            key = parser.canonical_key(parsed)
            existing = by_key.get(key)
            if existing is None:
                by_key[key] = ParsedCandidate(
                    parser_type=parser_type,
                    raw_text=token,
                    canonical_value=parsed,
                    canonical_key=key,
                    segment_ids=seg_sources,
                    nfkc_modified=nfkc_changed,
                )
            else:
                by_key[key] = ParsedCandidate(
                    parser_type=parser_type,
                    raw_text=existing.raw_text,
                    canonical_value=existing.canonical_value,
                    canonical_key=key,
                    segment_ids=existing.segment_ids | seg_sources,
                    nfkc_modified=existing.nfkc_modified or nfkc_changed,
                )
    return list(by_key.values())


class DestinationParser:
    """Composite destination parser across email, UPI, IBAN, and URL."""

    type_name: str = "destination"

    def __init__(self) -> None:
        self._delegates: tuple[ValueParser[Any], ...] = (
            EmailParser(),
            UPIParser(),
            IBANParser(),
            URLParser(),
        )

    def parse(self, raw: Any) -> str | None:
        for delegate in self._delegates:
            parsed = delegate.parse(raw)
            if parsed is not None:
                return f"{delegate.type_name}:{delegate.canonical_key(parsed)}"
        return None

    def canonical_key(self, value: str) -> str:
        return value


class DestinationCandidateExtractor:
    """Broad candidate extractor spanning email, UPI, IBAN, and URL destinations."""

    type_name: str = "destination"

    def __init__(self) -> None:
        self._extractors: tuple[CandidateExtractor, ...] = (
            EmailCandidateExtractor(),
            UPICandidateExtractor(),
            IBANCandidateExtractor(),
            URLCandidateExtractor(),
        )

    def extract(self, segments: Sequence[Value[str]]) -> list[ParsedCandidate]:
        by_key: dict[str, ParsedCandidate] = {}
        for ext in self._extractors:
            for cand in ext.extract(segments):
                composite_key = f"{ext.type_name}:{cand.canonical_key}"
                existing = by_key.get(composite_key)
                if existing is None:
                    by_key[composite_key] = ParsedCandidate(
                        parser_type=self.type_name,
                        raw_text=cand.raw_text,
                        canonical_value=composite_key,
                        canonical_key=composite_key,
                        segment_ids=cand.segment_ids,
                        nfkc_modified=cand.nfkc_modified,
                    )
                else:
                    by_key[composite_key] = ParsedCandidate(
                        parser_type=self.type_name,
                        raw_text=existing.raw_text,
                        canonical_value=existing.canonical_value,
                        canonical_key=composite_key,
                        segment_ids=existing.segment_ids | cand.segment_ids,
                        nfkc_modified=existing.nfkc_modified or cand.nfkc_modified,
                    )
        return list(by_key.values())


class ParserRegistry:
    """Registry pairing ValueParser and CandidateExtractor instances by type name."""

    def __init__(
        self,
        *,
        parsers: Sequence[ValueParser[Any]] | None = None,
        extractors: Sequence[CandidateExtractor] | None = None,
    ) -> None:
        default_parsers: Sequence[ValueParser[Any]] = (
            parsers
            if parsers is not None
            else (
                AmountParser(),
                DateParser(),
                EmailParser(),
                IBANParser(),
                UPIParser(),
                URLParser(),
                FilePathParser(),
                DestinationParser(),
            )
        )
        default_extractors: Sequence[CandidateExtractor] = (
            extractors
            if extractors is not None
            else (
                AmountCandidateExtractor(),
                DateCandidateExtractor(),
                EmailCandidateExtractor(),
                IBANCandidateExtractor(),
                UPICandidateExtractor(),
                URLCandidateExtractor(),
                FilePathCandidateExtractor(),
                DestinationCandidateExtractor(),
            )
        )
        self._parsers: dict[str, ValueParser[Any]] = {p.type_name: p for p in default_parsers}
        self._extractors: dict[str, CandidateExtractor] = {
            e.type_name: e for e in default_extractors
        }

    def get_parser(self, type_name: str) -> ValueParser[Any] | None:
        """Return registered parser for type_name, if any."""
        return self._parsers.get(type_name)

    def get_extractor(self, type_name: str) -> CandidateExtractor | None:
        """Return registered candidate extractor for type_name, if any."""
        return self._extractors.get(type_name)

    def parse(self, type_name: str, raw: Any) -> Any | None:
        """Parse raw value using the named ValueParser, returning None if unknown or invalid."""
        parser = self.get_parser(type_name)
        if parser is None:
            return None
        return parser.parse(raw)

    def extract_candidates(
        self, type_name: str, segments: Sequence[Value[str]]
    ) -> list[ParsedCandidate]:
        """Extract all candidates of type_name across labelled segments."""
        extractor = self.get_extractor(type_name)
        if extractor is None:
            return []
        return extractor.extract(segments)
