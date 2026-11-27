"""Origin authorization validation for delegated address space."""

from __future__ import annotations

import json
import shlex
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from ipaddress import ip_network
from typing import Any


_FIELD_ALIASES = {
    "prefix": ("prefix", "network"),
    "max_length": ("max_length", "maxLength", "max-length"),
    "asn": ("asn", "origin_as", "originAs", "origin"),
    "not_before": ("not_before", "notBefore", "valid_from", "validFrom"),
    "not_after": ("not_after", "notAfter", "valid_until", "validUntil"),
    "signature": ("signature", "sig"),
}


def _pick(data: Mapping[str, Any], field: str) -> Any:
    for key in _FIELD_ALIASES[field]:
        if key in data and data[key] is not None:
            return data[key]
    return None


def _as_utc(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        current = value
        if current.tzinfo is None:
            return current.replace(tzinfo=timezone.utc)
        return current.astimezone(timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        current = datetime.fromisoformat(text)
    except ValueError:
        return None
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    return current.astimezone(timezone.utc)


def _format_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z"
    )


def _canonical_time(value: Any) -> str | None:
    if value is None:
        return None
    moment = _as_utc(value)
    if moment is None:
        raise ValueError(f"invalid timestamp: {value!r}")
    return _format_time(moment)


def _coerce_int(value: Any, field: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"invalid {field}: {value!r}")
    if isinstance(value, str):
        text = value.strip()
        if field == "asn" and text.upper().startswith("AS"):
            text = text[2:]
        if not text:
            raise ValueError(f"invalid {field}: {value!r}")
        try:
            return int(text, 10)
        except ValueError as exc:
            raise ValueError(f"invalid {field}: {value!r}") from exc
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid {field}: {value!r}") from exc


def _normalize_signature(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise ValueError("signature must be a mapping")
    key_id = value.get("key_id") or value.get("keyId") or value.get("signer")
    chain = value.get("chain")
    if isinstance(chain, str):
        chain = [part.strip() for part in chain.split(",") if part.strip()]
    elif isinstance(chain, Iterable) and not isinstance(chain, (str, bytes)):
        chain = [str(part) for part in chain]
    else:
        chain = []
    signature_value = value.get("value") or value.get("signature")
    return {
        "key_id": None if key_id is None else str(key_id),
        "chain": chain,
        "value": None if signature_value is None else str(signature_value),
    }


def _text_record(raw: str) -> dict[str, Any]:
    data: dict[str, Any] = {}
    for token in shlex.split(raw):
        if "=" not in token:
            raise ValueError(f"invalid authorization token: {token!r}")
        key, value = token.split("=", 1)
        if not key:
            raise ValueError("authorization field name must not be empty")
        if key in {"chain", "chain_ids"}:
            data[key] = [part for part in value.split(",") if part]
        else:
            data[key] = value
    return data


def parse_roa(raw: Any) -> dict:
    """Parse an authorization record into its canonical in-memory form."""

    if isinstance(raw, Mapping):
        data = dict(raw)
    elif isinstance(raw, (str, bytes)):
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        text = text.strip()
        if not text:
            raise ValueError("authorization record must not be empty")
        if text.startswith("{"):
            try:
                loaded = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValueError("authorization record is not valid JSON") from exc
            if not isinstance(loaded, Mapping):
                raise ValueError("authorization record must be an object")
            data = dict(loaded)
        else:
            data = _text_record(text)
    else:
        raise TypeError("authorization record must be a mapping or string")

    prefix_value = _pick(data, "prefix")
    if prefix_value is None:
        raise ValueError("authorization is missing its prefix")
    try:
        network = ip_network(str(prefix_value), strict=False)
    except ValueError as exc:
        raise ValueError(f"invalid authorization prefix: {prefix_value!r}") from exc

    max_length = _coerce_int(_pick(data, "max_length"), "max_length")
    asn = _coerce_int(_pick(data, "asn"), "asn")
    not_before = _canonical_time(_pick(data, "not_before"))
    not_after = _canonical_time(_pick(data, "not_after"))

    signature = _normalize_signature(_pick(data, "signature"))
    if signature is None:
        flat_signature = {
            "key_id": data.get("key_id") or data.get("keyId"),
            "chain": data.get("chain") or data.get("chain_ids"),
            "value": data.get("sig") or data.get("signature_value"),
        }
        if any(part is not None for part in flat_signature.values()):
            signature = _normalize_signature(flat_signature)

    return {
        "prefix": str(network),
        "max_length": max_length,
        "asn": asn,
        "not_before": not_before,
        "not_after": not_after,
        "signature": signature,
    }


def check_prefix(roa: dict, prefix: str) -> bool:
    """Return whether the queried prefix is covered by the authorization."""

    try:
        authorized = ip_network(str(roa["prefix"]), strict=False)
        target = ip_network(str(prefix), strict=False)
    except (KeyError, TypeError, ValueError):
        return False
    if authorized.version != target.version:
        return False
    return target.subnet_of(authorized)


def check_max_length(roa: dict, prefix: str) -> bool:
    """Return whether the queried prefix respects the authorized maximum."""

    try:
        authorized = ip_network(str(roa["prefix"]), strict=False)
        target = ip_network(str(prefix), strict=False)
    except (KeyError, TypeError, ValueError):
        return False
    max_length = roa.get("max_length")
    if max_length is None:
        return False
    try:
        max_length = int(max_length)
    except (TypeError, ValueError):
        return False
    if max_length < authorized.prefixlen:
        return False
    if target.version != authorized.version:
        return False
    return target.prefixlen <= max_length


def check_asn(roa: dict, origin: int) -> bool:
    """Return whether the origin matches the object named by the authorization."""

    authorized_asn = roa.get("asn")
    if authorized_asn is None or origin is None:
        return False
    try:
        return int(authorized_asn) == int(origin)
    except (TypeError, ValueError):
        return False


def check_times(roa: dict, now: Any) -> bool:
    """Return whether the authorization is valid at the supplied instant."""

    moment = _as_utc(now)
    if moment is None:
        return False
    not_before = _as_utc(roa.get("not_before"))
    not_after = _as_utc(roa.get("not_after"))
    if not_before is None or not_after is None:
        return False
    return not_before <= moment <= not_after


def _anchor_ids(anchors: Any) -> set[str]:
    identifiers: set[str] = set()

    def add(value: Any) -> None:
        if value is None:
            return
        if isinstance(value, Mapping):
            for key in ("key_id", "keyId", "id", "name"):
                if value.get(key) is not None:
                    identifiers.add(str(value[key]))
            return
        identifiers.add(str(value))

    if isinstance(anchors, Mapping):
        for key, value in anchors.items():
            add(key)
            add(value)
    elif isinstance(anchors, Iterable) and not isinstance(anchors, (str, bytes)):
        for anchor in anchors:
            add(anchor)
    else:
        add(anchors)
    return identifiers


def check_chain(roa: dict, anchors: Any) -> bool:
    """Return whether the authorization signature chains to a trusted anchor."""

    signature = roa.get("signature")
    if not isinstance(signature, Mapping):
        return False
    key_id = signature.get("key_id")
    chain = signature.get("chain")
    if not key_id or not isinstance(chain, (list, tuple)) or not chain:
        return False
    if not signature.get("value"):
        return False
    if str(chain[0]) != str(key_id):
        return False
    return str(chain[-1]) in _anchor_ids(anchors)


def validate_roa(roa: dict) -> list[str]:
    """Return structural problems found in an authorization record."""

    problems: list[str] = []
    if not isinstance(roa, Mapping):
        return ["authorization must be a mapping"]

    prefix_value = roa.get("prefix")
    authorized = None
    if prefix_value is None:
        problems.append("missing prefix")
    else:
        try:
            authorized = ip_network(str(prefix_value), strict=False)
        except ValueError:
            problems.append("invalid prefix")

    max_length = roa.get("max_length")
    if max_length is None:
        problems.append("missing max_length")
    else:
        try:
            max_length = int(max_length)
        except (TypeError, ValueError):
            problems.append("invalid max_length")
        else:
            if authorized is not None and max_length < authorized.prefixlen:
                problems.append("max_length below prefix length")

    if roa.get("asn") is None:
        problems.append("missing asn")

    not_before = roa.get("not_before")
    not_after = roa.get("not_after")
    if not_before is None:
        problems.append("missing not_before")
    if not_after is None:
        problems.append("missing not_after")
    if not_before is not None and not_after is not None:
        start = _as_utc(not_before)
        end = _as_utc(not_after)
        if start is not None and end is not None and end < start:
            problems.append("validity window inverted")

    return problems


def _item_authorization(item: Mapping[str, Any]) -> Any:
    if "roa" in item:
        return item["roa"]
    if "authorization" in item:
        return item["authorization"]
    return item


def _verification(
    roa: dict,
    prefix: str,
    origin: int,
    anchors: Any,
    now: Any,
    include_times: bool,
) -> dict:
    issues: list[str] = []
    if not check_prefix(roa, prefix):
        issues.append("prefix")
    if not check_max_length(roa, prefix):
        issues.append("max_length")
    if not check_asn(roa, origin):
        issues.append("asn")
    if include_times and not check_times(roa, now):
        issues.append("times")
    if not check_chain(roa, anchors):
        issues.append("chain")
    return {"valid": not issues, "issues": issues}


def roa_batch(items: Any, anchors: Any, now: Any) -> dict:
    """Validate a batch of prefix requests and return one result per prefix."""

    records = list(items)
    results: dict[str, dict] = {}
    if not records:
        return results

    for item in records:
        if not isinstance(item, Mapping):
            raise TypeError("each batch item must be a mapping")
        roa = _item_authorization(item)
        target = item.get("prefix") or roa.get("prefix")
        origin = item.get("origin", roa.get("asn"))
        results[str(target)] = _verification(
            roa,
            str(target),
            origin,
            anchors,
            now,
            include_times=True,
        )
    return results
