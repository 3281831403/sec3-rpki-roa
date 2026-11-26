from datetime import datetime, timezone

from roachk.verify import (
    check_max_length,
    check_prefix,
    check_times,
    parse_roa,
    roa_batch,
)


NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
ANCHORS = ["root"]


def _roa(prefix="192.0.2.0/24", max_length=24, asn=64512, **overrides):
    record = {
        "prefix": prefix,
        "max_length": max_length,
        "asn": asn,
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2026-12-31T23:59:59Z",
        "signature": {
            "key_id": "leaf",
            "chain": ["leaf", "root"],
            "value": "signature",
        },
    }
    record.update(overrides)
    return record


def test_parse_authorization_from_wire_text():
    raw = (
        "prefix=192.0.2.0/24 maxLength=24 asn=64512 "
        "notBefore=2026-01-01T00:00:00Z "
        "notAfter=2026-12-31T23:59:59Z "
        "key_id=leaf chain=leaf,root value=signature"
    )
    parsed = parse_roa(raw)
    assert parsed["prefix"] == "192.0.2.0/24"
    assert parsed["max_length"] == 24
    assert parsed["asn"] == 64512
    assert parsed["not_before"] == "2026-01-01T00:00:00Z"
    assert parsed["not_after"] == "2026-12-31T23:59:59Z"
    assert parsed["signature"]["chain"] == ["leaf", "root"]


def test_prefix_must_be_covered_by_authorization():
    roa = _roa()
    assert check_prefix(roa, "192.0.2.0/24") is True
    assert check_prefix(roa, "192.0.2.0/25") is True
    assert check_prefix(roa, "192.0.0.0/24") is False


def test_max_length_caps_the_queried_prefix():
    roa = _roa(max_length=24)
    assert check_max_length(roa, "192.0.2.0/24") is True
    assert check_max_length(roa, "192.0.2.0/25") is False


def test_validity_window_is_enforced():
    roa = _roa()
    assert check_times(roa, NOW) is True
    assert check_times(roa, datetime(2027, 1, 1, tzinfo=timezone.utc)) is False
    assert check_times(roa, datetime(2025, 12, 31, tzinfo=timezone.utc)) is False


def test_batch_keeps_each_prefix_independent():
    roa_v6 = _roa(prefix="2001:db8:1::/48", max_length=48)
    roa_v4 = _roa(prefix="192.0.2.0/24", max_length=24)
    items = [
        {"roa": roa_v6, "prefix": "2001:db8:1::/48", "origin": 64512},
        {"roa": roa_v4, "prefix": "192.0.2.0/24", "origin": 64512},
    ]
    results = roa_batch(items, ANCHORS, NOW)
    assert results["2001:db8:1::/48"]["valid"] is True
    assert results["192.0.2.0/24"]["valid"] is True