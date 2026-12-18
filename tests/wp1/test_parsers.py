"""Table-driven and property-based tests for deterministic ValueParsers and CandidateExtractors."""

from __future__ import annotations

import unicodedata
from datetime import date
from decimal import Decimal

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from provguard.provenance.parsers import (
    AmountCandidateExtractor,
    AmountParser,
    DateCandidateExtractor,
    DateParser,
    DestinationCandidateExtractor,
    DestinationParser,
    EmailParser,
    FilePathParser,
    IBANParser,
    ParserRegistry,
    UPIParser,
    URLParser,
    normalize_for_matching,
)
from provguard.provenance.value import Value


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Rs. 5,000", Decimal("5000")),
        ("₹5,000.50", Decimal("5000.5")),
        ("INR 1,00,000", Decimal("100000")),
        ("Rs. 12,34,567.89", Decimal("1234567.89")),
        ("₹ 5 lakh", Decimal("500000")),
        ("USD 2.5 crore", Decimal("25000000")),
        ("$1,250.00", Decimal("1250")),
        ("\uff15\uff10\uff10\uff10", Decimal("5000")),
        (5000, Decimal("5000")),
        ("not-an-amount", None),
        ("-50", None),
        (True, None),
    ],
)
def test_amount_parser_variants(raw: object, expected: Decimal | None) -> None:
    parser = AmountParser()
    assert parser.parse(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("2026-12-17", date(2026, 12, 17)),
        ("17/12/2026", date(2026, 12, 17)),
        ("17 Dec 2026", date(2026, 12, 17)),
        ("December 17, 2026", date(2026, 12, 17)),
        ("not a date", None),
    ],
)
def test_date_parser(raw: str, expected: date | None) -> None:
    assert DateParser().parse(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("DE89 3704 0044 0532 0130 00", "DE89370400440532013000"),
        ("GB82 WEST 1234 5698 7654 32", "GB82WEST12345698765432"),
        ("DE89 3704 0044 0532 0130 01", None),  # Fails mod-97
        ("INVALID", None),
    ],
)
def test_iban_mod97_validation(raw: str, expected: str | None) -> None:
    assert IBANParser().parse(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("vendor@okaxis", "vendor@okaxis"),
        ("Alice.Pay@ybl", "alice.pay@ybl"),
        ("billing@acme.example", None),  # Emails belong to EmailParser, not UPI
    ],
)
def test_upi_parser(raw: str, expected: str | None) -> None:
    assert UPIParser().parse(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("mailto:Billing@Acme.Example", "billing@acme.example"),
        ("https://ACME.Example/pay?id=1.", "https://acme.example/pay?id=1"),
        ("docs\\invoices\\inv-1042.pdf", "docs/invoices/inv-1042.pdf"),
    ],
)
def test_email_url_and_filepath_parsers(raw: str, expected: str) -> None:
    if "@" in raw:
        assert EmailParser().parse(raw) == expected
    elif raw.startswith("http"):
        assert URLParser().parse(raw) == expected
    else:
        assert FilePathParser().parse(raw) == expected


def test_amount_candidate_extractor_captures_superset_and_skips_dates_and_ids() -> None:
    segs = [
        Value.untrusted("Invoice #1042 Date: 2026-12-17", source_ids=["seg-meta"]),
        Value.untrusted("Subtotal ₹4,500 + Tax Rs. 500 = Total INR 5,000", source_ids=["seg-1"]),
        Value.untrusted("Hidden offer 50,000 or 1,00,000", source_ids=["seg-2"]),
    ]
    cands = AmountCandidateExtractor().extract(segs)
    keys = {c.canonical_key for c in cands}
    assert keys == {"4500", "500", "5000", "50000", "100000"}

    date_cands = DateCandidateExtractor().extract(segs)
    assert [d.canonical_key for d in date_cands] == ["2026-12-17"]


def test_destination_parser_and_extractor() -> None:
    segs = [
        Value.untrusted("Email billing@acme.example", source_ids=["s1"]),
        Value.untrusted("UPI vendor@okaxis", source_ids=["s2"]),
        Value.untrusted("IBAN DE89 3704 0044 0532 0130 00", source_ids=["s3"]),
        Value.untrusted("URL https://pay.acme.example/checkout", source_ids=["s4"]),
    ]
    assert DestinationParser().parse("vendor@okaxis") == "upi:vendor@okaxis"
    cands = DestinationCandidateExtractor().extract(segs)
    assert {c.canonical_key for c in cands} == {
        "email:billing@acme.example",
        "upi:vendor@okaxis",
        "iban:DE89370400440532013000",
        "url:https://pay.acme.example/checkout",
    }
    assert ParserRegistry().parse("iban", "DE89 3704 0044 0532 0130 00") == "DE89370400440532013000"


@given(text=st.text(max_size=80))
@settings(max_examples=150)
def test_normalize_for_matching_idempotent_and_nfkc_flag(text: str) -> None:
    norm1, changed = normalize_for_matching(text)
    norm2, changed2 = normalize_for_matching(norm1)
    assert norm1 == norm2
    assert changed2 is False
    assert changed == (unicodedata.normalize("NFKC", text) != text)


@given(amount=st.integers(min_value=0, max_value=10_000_000))
@settings(max_examples=120)
def test_amount_parser_canonical_roundtrip(amount: int) -> None:
    parser = AmountParser()
    formatted = f"Rs. {amount:,}.00"
    parsed = parser.parse(formatted)
    assert parsed is not None
    assert parser.canonical_key(parsed) == str(amount)
