"""Clean and size REA result values before serialization. Page offsets count source characters."""
from __future__ import annotations

import json
import re
from typing import Any

RESULT_BUDGET = 6000
CODE_BUDGET = 10000
MAX_STRING = 400

_ENVELOPE_NOISE = {"parameters", "predicate_type", "analysis_profile", "raw_result", "environment",
                   "relationship_coverage", "evidence_links", "locations", "artifact"}
_LOW_LEVEL = re.compile(r"(_rva|_hex|_offset|_location|_locations|_stamp|_chain)$|^(location|locations|index|reserved|characteristics|code_page)$")
LIST_STEPS = ((40, 10), (30, 6), (25, 4), (20, 3), (15, 2), (10, 1), (6, 0), (3, 0))


def _drop_empty(value: Any) -> Any:
    """Drop null fields only: an empty list ("no matches") is evidence the model must see."""
    if isinstance(value, dict):
        cleaned = {key: _drop_empty(item) for key, item in value.items()}
        return {key: item for key, item in cleaned.items() if item is not None}
    if isinstance(value, list):
        return [_drop_empty(item) for item in value]
    return value


def clean_result(payload: Any) -> Any:
    """Unwrap REA's evidence envelope: keep identity, provenance and the normalized result."""
    if isinstance(payload, dict) and len(payload) == 1 and isinstance(payload.get("result"), dict):
        payload = payload["result"]  # e.g. open_binary / binary_session wrap everything in {"result": ...}
    if not isinstance(payload, dict) or "normalized_result" not in payload:
        return _drop_empty(payload)
    subject = payload.get("subject") or {}
    out = {
        "evidence_id": payload.get("evidence_id"),
        "subject": {key: subject.get(key) for key in ("name", "format", "architecture", "local_path") if subject.get(key)},
        "provider": (payload.get("provider") or {}).get("id"),
        "confidence": payload.get("confidence"),
        "authority": payload.get("authority"),
    }
    out.update({key: value for key, value in payload.items()
                if key not in _ENVELOPE_NOISE and key not in out and key not in ("normalized_result", "subject", "provider")})
    normalized = payload.get("normalized_result")
    if isinstance(normalized, dict):
        out["result"] = {key: value for key, value in normalized.items() if key not in _ENVELOPE_NOISE}
    else:
        out["result"] = normalized
    return _drop_empty(out)


def shape(value: Any, outer: int, inner: int, low_level: bool, path: str = "", depth: int = 0) -> Any:
    if isinstance(value, dict):
        return {key: shape(item, outer, inner, low_level, f"{path}.{key}" if path else key, depth)
                for key, item in value.items() if low_level or not _LOW_LEVEL.search(key)}
    if isinstance(value, list):
        limit = outer if depth == 0 else inner
        if limit == 0:
            return f"[{len(value)} items; key_path={path}]"
        shown = [shape(item, outer, inner, low_level, f"{path}[{index}]", depth + 1) for index, item in enumerate(value[:limit])]
        if len(value) > limit:
            shown.append(f"+{len(value) - limit} more; key_path={path} offset={limit}")
        return shown
    if isinstance(value, str) and len(value) > MAX_STRING:
        return value[:MAX_STRING] + f"...[{len(value) - MAX_STRING} more characters]"
    return value


def _size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=True))


def _outline(key: str, item: Any) -> Any:
    if isinstance(item, list):
        return f"[{len(item)} items; key_path={key}]"
    if isinstance(item, dict):
        return f"object with keys {list(item)[:12]}; key_path={key}"
    return shape(item, 1, 0, False)


def text_page(text: str, budget: int) -> str:
    """Longest source prefix whose JSON string, including quotes, fits."""
    high = min(len(text), budget - 2)
    if high <= 0:
        return ""
    if _size(text[:high]) <= budget:
        return text[:high]
    low = 0
    while low < high:
        mid = (low + high + 1) // 2
        if _size(text[:mid]) <= budget:
            low = mid
        else:
            high = mid - 1
    return text[:low]


def _bounded_outline(payload: dict, budget: int) -> dict:
    # Account for each entry once. Reserve enough room for the omission marker.
    def marker(count):
        return {"more_keys": f"+{count} more keys, read the result with rea_read_result"}

    room = budget - _size(marker(len(payload)))
    if room < 0:
        return {}
    shown = {}
    for key, value in payload.items():
        if key == "more_keys":
            continue
        item = _outline(key, value)
        cost = _size({key: item})  # braces cost the same as the comma and space
        if cost <= room:
            shown[key] = item
            room -= cost
        if room < 7:
            break
    if len(shown) < len(payload):
        shown.update(marker(len(payload) - len(shown)))
    return shown


def summarize(payload: Any, budget: int = RESULT_BUDGET) -> tuple[Any, bool]:
    """Fit the encoded value in budget without ever slicing serialized JSON."""
    if budget < 2:
        raise ValueError("A JSON summary needs at least two characters.")
    if _size(payload) <= budget:
        return payload, False
    for outer, inner in LIST_STEPS:
        shaped = shape(payload, outer, inner, False)
        if _size(shaped) <= budget:
            return shaped, True
    if isinstance(payload, dict):
        return _bounded_outline(payload, budget), True
    if isinstance(payload, list):
        return text_page(f"[{len(payload)} items, read with rea_read_result offset=0]", budget), True
    text = str(payload)
    suffix = f"...[{len(text)} more characters]"
    if _size(suffix) > budget:
        return text_page(text, budget), True
    prefix = text_page(text, budget - len(suffix))
    return prefix + f"...[{len(text) - len(prefix)} more characters]", True


def walk(payload: Any, path: str) -> Any:
    """Follow a path like 'imports[2].functions' into a stored result."""
    current = payload
    for name, index in re.findall(r"([^.\[\]]+)|\[(\d+)\]", path or ""):
        if name:
            if not isinstance(current, dict) or name not in current:
                keys = list(current)[:20] if isinstance(current, dict) else []
                raise KeyError(f"no key '{name}' here" + (f"; keys: {keys}" if keys else ""))
            current = current[name]
        else:
            if not isinstance(current, list) or int(index) >= len(current):
                raise KeyError(f"index [{index}] is out of range")
            current = current[int(index)]
    return current
