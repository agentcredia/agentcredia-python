"""Reading the class's old spelling for a while (plan 31 section 5 point 3; D392).

The class Unknown is called Unassigned. A token signed, a policy saved or a
decision answer given before the rename can still say ``unknown``, so these
readers turn the old spelling into the new one before the contract reads it.
The evidence basis ``unknown`` is never touched, nor ``ruleSet: "unknown"``.

Each read of the old spelling is told to a listener, by place, so the
service can count it; plan 31 row H2 removes this module once the count
has stayed at zero for seven days. It mirrors the contract's
``legacy-unassigned.ts``.
"""

from __future__ import annotations

from typing import Any, Callable

OLD_CLASS = "unknown"
NEW_CLASS = "unassigned"

_listener: Callable[[str], None] = lambda place: None


def set_legacy_read_listener(fn: Callable[[str], None]) -> None:
    """Told the place of every read of the old spelling: token, policy or answer."""
    global _listener
    _listener = fn


def _heard(place: str) -> None:
    try:
        _listener(place)
    except Exception:  # noqa: BLE001 - a failing counter never changes what is read
        pass


def _rename_key(v: dict[str, Any], old: str, new: str, place: str) -> dict[str, Any]:
    if old not in v or new in v:
        return v
    _heard(place)
    return {(new if k == old else k): val for k, val in v.items()}


def upgrade_legacy_token_result(v: object) -> object:
    """A token's result: the class and its reason claim in the new spelling."""
    if not isinstance(v, dict):
        return v
    out = v
    if out.get("class") == OLD_CLASS:
        _heard("token")
        out = {**out, "class": NEW_CLASS}
    return _rename_key(out, "unknown", "unassigned", "token")


def upgrade_legacy_result_fields(v: object, place: str = "answer") -> object:
    """A decision answer's result: ``class`` and ``unknownReason`` in the new spelling."""
    if not isinstance(v, dict):
        return v
    out = v
    if out.get("class") == OLD_CLASS:
        _heard(place)
        out = {**out, "class": NEW_CLASS}
    return _rename_key(out, "unknownReason", "unassignedReason", place)


def _upgrade_conditions(v: object) -> object:
    if isinstance(v, list):
        return [_upgrade_conditions(x) for x in v]
    if not isinstance(v, dict):
        return v
    out = {k: (_upgrade_conditions(val) if isinstance(val, (dict, list)) else val) for k, val in v.items()}
    if out.get("field") == "unknown_reason":
        _heard("policy")
        out["field"] = "unassigned_reason"
    if out.get("field") == "class":
        if out.get("value") == OLD_CLASS:
            _heard("policy")
            out["value"] = NEW_CLASS
        values = out.get("values")
        if isinstance(values, list) and OLD_CLASS in values:
            _heard("policy")
            out["values"] = [NEW_CLASS if x == OLD_CLASS else x for x in values]
    return out


def upgrade_legacy_policy(body: object) -> object:
    """A policy body: ``onUnknown``, the ``unknown_reason`` field and class values in the new spelling."""
    if not isinstance(body, dict):
        return body
    out = _rename_key(body, "onUnknown", "onUnassigned", "policy")
    out = dict(out)
    for key in ("where", "rules"):
        if key in out:
            out[key] = _upgrade_conditions(out[key])
    return out
