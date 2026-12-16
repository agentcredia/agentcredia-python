"""The contract, as the Python SDK implements it (plan 07 G4; S11).

A second implementation of ``packages/contract``, not a port of its
internals: every function here is held to the contract's shared fixtures
(``packages/contract/fixtures``), the same cases the TypeScript side runs.
It reads JSON values as JSON has them, so where JavaScript and Python
differ the JavaScript reading wins: lengths count UTF-16 code units, a whole
number may arrive as ``3.0``, ``True`` is never ``1``, and an anchored
pattern matches the whole string.

Pure: no clock, no network, nothing logged. Nothing here classifies an
interaction; the policy match reads a result our engine already made.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
from datetime import datetime
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Literal

from . import _constants as K
from ._legacy_unassigned import (
    upgrade_legacy_policy,
    upgrade_legacy_result_fields,
    upgrade_legacy_token_result,
)

Json = Any
Reading = dict[str, Any]

# --- JSON as JavaScript reads it -------------------------------------------


def is_record(v: object) -> bool:
    """A JSON object (never an array or null)."""
    return isinstance(v, dict)


def js_length(s: str) -> int:
    """A string's ``length`` in JavaScript: UTF-16 code units."""
    return len(s.encode("utf-16-le", "surrogatepass")) // 2


def is_number(v: object) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def is_integer(v: object) -> bool:
    """``Number.isInteger``: a whole number, ``3.0`` included; never a boolean."""
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return True
    return isinstance(v, float) and math.isfinite(v) and v.is_integer()


def is_safe_integer(v: object) -> bool:
    return is_integer(v) and abs(v) <= 2**53 - 1  # type: ignore[arg-type]


def same(a: object, b: object) -> bool:
    """JavaScript's strict equality on JSON values (``true !== 1``)."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a is b
    if is_number(a) and is_number(b):
        return a == b
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    if a is None or b is None:
        return a is None and b is None
    return a is b


def includes(values: list[Any], v: object) -> bool:
    return any(same(x, v) for x in values)


def _set_key(v: object) -> object:
    """A key equal for values a JavaScript ``Set`` keeps once (SameValueZero)."""
    if isinstance(v, bool):
        return ("b", v)
    if is_number(v):
        f = float(v)  # type: ignore[arg-type]
        return ("n", "nan" if f != f else f)
    if isinstance(v, str):
        return ("s", v)
    if v is None:
        return ("null",)
    return ("o", id(v))


def has_control(s: str) -> bool:
    return K.CONTROL.search(s) is not None


def strip_control_characters(value: str) -> str:
    """A sender's text with its control characters removed (D99)."""
    return K.CONTROL.sub("", value)


def parses_as_date(s: object) -> bool:
    """``!Number.isNaN(Date.parse(s))`` for the forms a sender writes."""
    if not isinstance(s, str) or s.strip() == "":
        return False
    try:
        datetime.fromisoformat(s.replace("Z", "+00:00").replace("z", "+00:00"))
        return True
    except ValueError:
        pass
    try:
        parsedate_to_datetime(s)
        return True
    except (TypeError, ValueError, IndexError):
        return False


def json_loads(text: str) -> Json:
    """``JSON.parse``: no NaN or Infinity, which JSON does not have."""

    def refuse(name: str) -> Json:
        raise ValueError(f"not JSON: {name}")

    return json.loads(text, parse_constant=refuse)


def json_dumps(value: Json) -> str:
    """``JSON.stringify`` for the SDK's own values: compact, UTF-8 kept."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


# --- keys (D146, D156) -------------------------------------------------------

KeyKind = Literal["public", "secret"]


def key_kind(value: object) -> KeyKind | None:
    """The key's kind by its prefix alone, without knowing whether it works."""
    if not isinstance(value, str):
        return None
    for kind, prefix in K.KEYS["prefixes"].items():
        if value.startswith(prefix) and len(value) > len(prefix):
            return kind  # type: ignore[return-value]
    return None


def is_well_formed_key(value: object, kind: KeyKind | None = None) -> bool:
    """The prefix and a full base62 body."""
    found = key_kind(value)
    if found is None or (kind is not None and found != kind):
        return False
    body = value[len(K.KEYS["prefixes"][found]) :]  # type: ignore[index]
    alphabet = K.KEYS["bodyAlphabet"]
    return len(body) == K.KEYS["bodyLength"] and all(ch in alphabet for ch in body)


# --- routes ------------------------------------------------------------------


def route_path(value: str) -> str | None:
    """The path with its query and fragment removed; None unless it starts with ``/``."""
    cut = min((i for i in (value.find("?"), value.find("#")) if i != -1), default=-1)
    path = value if cut == -1 else value[:cut]
    return path if path.startswith("/") else None


def is_sender_id(value: object) -> bool:
    return K.SENDER_ID.test(value)


# --- policies (plan 07 B1) ----------------------------------------------------


class _Refusal(Exception):
    def __init__(self, code: str, at: str) -> None:
        super().__init__(code)
        self.code = code
        self.at = at


def _only(obj: dict[str, Any], allowed: list[str], at: str) -> None:
    for key in obj:
        if key not in allowed:
            raise _Refusal("policy.unknown_field", f"{at}.{key}")


def _need(obj: dict[str, Any], keys: list[str], at: str) -> None:
    for key in keys:
        if key not in obj:
            raise _Refusal("policy.missing_field", f"{at}.{key}")


def _in_range(v: object, low: int, high: int) -> bool:
    return is_integer(v) and low <= v <= high  # type: ignore[operator]


def _text(v: object, most: int) -> bool:
    return isinstance(v, str) and v.strip() != "" and js_length(v) <= most and not has_control(v)


_HUMAN_CLASSES = ["human", "human_ai"]
_P = K.POLICY
_R = K.RESULT


def _value_fits(field: str, value: object) -> bool:
    def among(values: list[str]) -> bool:
        return isinstance(value, str) and value in values

    if field == "class":
        return among(_R["classes"])
    if field == "basis":
        # A result's bases and ``borrowed`` (D317).
        return among(_P["conditionBases"])
    if field == "unassigned_reason":
        return among(_R["unassignedReasons"])
    if field in ("agent", "source"):
        return K.POLICY_ID.test(value)
    if field == "agent_kind":
        return among(_R["agentKinds"])
    if field == "agent_category":
        return among(_R["agentCategories"])
    if field == "agent_name_basis":
        return among(_R["agentNameBases"])
    if field == "level":
        return among(_R["levels"])
    if field == "route":
        return _text(value, _P["routeMaxLength"])
    if field == "route_kind":
        return among(_P["routeKinds"])
    if field == "method":
        return among(_P["httpMethods"])
    if field in ("agent_named", "challenge_passed", "sensitive"):
        return isinstance(value, bool)
    return False


def _read_condition(
    raw: object, fields: list[str], at: str, allow_human: bool, allow_category: bool = False
) -> dict[str, Any]:
    if not is_record(raw):
        raise _Refusal("policy.not_an_object", at)
    assert isinstance(raw, dict)
    op = raw.get("op")
    if not isinstance(op, str) or op not in _P["operators"]:
        raise _Refusal("policy.comparison", f"{at}.op")
    if op == "equals":
        _only(raw, ["field", "op", "value"], at)
        _need(raw, ["field", "value"], at)
    else:
        _only(raw, ["field", "op", "values"], at)
        _need(raw, ["field", "values"], at)
    field = raw.get("field")
    every = _P["resultFields"] + _P["routeFields"]
    if not isinstance(field, str) or field not in every:
        raise _Refusal("policy.unknown_condition_field", f"{at}.field")
    # A category is read by every copy, and named by a saved policy only from plan 17 D3 (S6).
    if field == "agent_category" and not allow_category:
        raise _Refusal("policy.unknown_condition_field", f"{at}.field")
    if field not in fields:
        code = (
            "policy.result_field_in_where"
            if field in _P["resultFields"]
            else "policy.route_field_in_rule"
        )
        raise _Refusal(code, f"{at}.field")
    values = [raw["value"]] if op == "equals" else raw["values"]
    if (
        not isinstance(values, list)
        or len(values) == 0
        or len(values) > _P["conditionMaxValues"]
        or len({_set_key(v) for v in values}) != len(values)
    ):
        raise _Refusal("policy.bad_condition_value", at)
    for value in values:
        if not _value_fits(field, value):
            raise _Refusal("policy.bad_condition_value", at)
        if field == "class" and not allow_human and value in _HUMAN_CLASSES:
            raise _Refusal("policy.human_condition", at)
        # A level is a person's (plan 22 C7): named only where Human may be.
        if field == "level" and not allow_human:
            raise _Refusal("policy.human_condition", at)
    if op == "equals":
        return {"field": field, "op": "equals", "value": raw["value"]}
    return {"field": field, "op": "in", "values": values}


def _read_conditions(
    raw: object, fields: list[str], at: str, allow_human: bool, least: int, allow_category: bool = False
) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        raise _Refusal("policy.not_an_object", at)
    if len(raw) < least or len(raw) > _P["maxConditions"]:
        raise _Refusal("policy.bad_count", at)
    return [
        _read_condition(c, fields, f"{at}[{i}]", allow_human, allow_category) for i, c in enumerate(raw)
    ]


def _read_action(raw: object, at: str) -> dict[str, Any]:
    if not is_record(raw):
        raise _Refusal("policy.not_an_object", at)
    assert isinstance(raw, dict)
    action = raw.get("action")
    if not isinstance(action, str) or action not in _R["actions"]:
        raise _Refusal("policy.unknown_action", f"{at}.action")
    if action == "rate_limit":
        _only(raw, ["action", "perMinute"], at)
        per = raw.get("perMinute")
        if not _in_range(per, _P["rateLimitMinPerMinute"], _P["rateLimitMaxPerMinute"]):
            raise _Refusal("policy.bad_rate", f"{at}.perMinute")
        return {"action": action, "perMinute": per}
    if action == "review":
        _only(raw, ["action", "expiresAfterMinutes", "onExpiry"], at)
        minutes = raw.get("expiresAfterMinutes")
        on_expiry = raw.get("onExpiry")
        if (
            not _in_range(minutes, _P["reviewExpiryMinMinutes"], _P["reviewExpiryMaxMinutes"])
            or not isinstance(on_expiry, str)
            or on_expiry not in _P["reviewExpiryOutcomes"]
        ):
            raise _Refusal("policy.review_incomplete", at)
        return {"action": action, "expiresAfterMinutes": minutes, "onExpiry": on_expiry}
    _only(raw, ["action"], at)
    return {"action": action}


def _reading(read: Callable[[], dict[str, Any]]) -> Reading:
    try:
        return {"ok": True, "value": read()}
    except _Refusal as r:
        return {"ok": False, "error": r.code, "at": r.at}


_INFERRED_HUMAN_AI: dict[str, Any] = {
    "class": "human_ai",
    # A borrowed Human + AI is no stronger than an inferred one (D317).
    "basis": ["inferred", "borrowed"],
    "agent_named": False,
    "challenge_passed": [True, False],
}


def admits_inferred_human_ai(when: list[dict[str, Any]]) -> bool:
    """True when a rule's conditions let an inferred Human + AI result through (D40)."""

    def admits(c: dict[str, Any]) -> bool:
        if c["field"] not in _INFERRED_HUMAN_AI:
            return False
        allowed = _INFERRED_HUMAN_AI[c["field"]]
        options = allowed if isinstance(allowed, list) else [allowed]
        wanted = [c["value"]] if c["op"] == "equals" else c["values"]
        return any(includes(wanted, v) for v in options)

    return all(admits(c) for c in when)


_DRAFT_FIELDS = ["name", "state", "where", "rules", "onUnassigned"]


def read_policy_draft(
    body: object, allow_human_conditions: bool = False, allow_category_conditions: bool = False
) -> Reading:
    """A policy as the contract reads it: ``{ok, value}`` or ``{ok: False, error, at}``."""
    body = upgrade_legacy_policy(body)

    def read() -> dict[str, Any]:
        if not is_record(body):
            raise _Refusal("policy.not_an_object", "policy")
        assert isinstance(body, dict)
        _only(body, [*_DRAFT_FIELDS, "readBorrowed"], "policy")
        _need(body, _DRAFT_FIELDS, "policy")
        # Optional (D317): absent is false, so every policy saved before it reads as it did.
        read_borrowed = body.get("readBorrowed", _MISSING)
        if read_borrowed is not _MISSING and not isinstance(read_borrowed, bool):
            raise _Refusal("policy.bad_read_borrowed", "policy.readBorrowed")
        if not _text(body["name"], _P["nameMaxLength"]):
            raise _Refusal("policy.bad_name", "policy.name")
        if not isinstance(body["state"], str) or body["state"] not in _P["states"]:
            raise _Refusal("policy.bad_state", "policy.state")
        where = _read_conditions(
            body["where"],
            _P["routeFields"],
            "policy.where",
            allow_human_conditions,
            0,
            allow_category_conditions,
        )
        raw_rules = body["rules"]
        if not isinstance(raw_rules, list):
            raise _Refusal("policy.not_an_object", "policy.rules")
        if len(raw_rules) > _P["maxRules"]:
            raise _Refusal("policy.bad_count", "policy.rules")
        ids: set[str] = set()
        rules = []
        for i, raw in enumerate(raw_rules):
            at = f"policy.rules[{i}]"
            if not is_record(raw):
                raise _Refusal("policy.not_an_object", at)
            _only(raw, ["id", "when", "then"], at)
            _need(raw, ["id", "when", "then"], at)
            if not K.POLICY_ID.test(raw["id"]):
                raise _Refusal("policy.bad_condition_value", f"{at}.id")
            if raw["id"] in ids:
                raise _Refusal("policy.duplicate_rule", f"{at}.id")
            ids.add(raw["id"])
            rule = {
                "id": raw["id"],
                "when": _read_conditions(
                    raw["when"],
                    _P["resultFields"],
                    f"{at}.when",
                    allow_human_conditions,
                    1,
                    allow_category_conditions,
                ),
                "then": _read_action(raw["then"], f"{at}.then"),
            }
            if rule["then"]["action"] == "block" and admits_inferred_human_ai(rule["when"]):
                raise _Refusal("policy.block_on_inferred_human_ai", f"{at}.then")
            rules.append(rule)
        out = {
            "name": body["name"],
            "state": body["state"],
            "where": where,
            "rules": rules,
            "onUnassigned": _read_action(body["onUnassigned"], "policy.onUnassigned"),
        }
        if read_borrowed is True:
            out["readBorrowed"] = True
        return out

    return _reading(read)


def _read_fallback(raw: object) -> dict[str, Any]:
    at = "route.fallback"
    if not is_record(raw) or not isinstance(raw.get("action"), str):  # type: ignore[union-attr]
        raise _Refusal("route.bad_fallback", at)
    assert isinstance(raw, dict)
    action = raw["action"]
    if action == "challenge":
        _only(raw, ["action"], at)
        return {"action": "challenge"}
    if action == "rate_limit":
        _only(raw, ["action", "perMinute"], at)
        if not _in_range(
            raw.get("perMinute"), _P["rateLimitMinPerMinute"], _P["rateLimitMaxPerMinute"]
        ):
            raise _Refusal("policy.bad_rate", f"{at}.perMinute")
        return {"action": "rate_limit", "perMinute": raw["perMinute"]}
    if action == "unavailable":
        _only(raw, ["action", "retryAfterSeconds"], at)
        if not _in_range(
            raw.get("retryAfterSeconds"), _P["retryAfterMinSeconds"], _P["retryAfterMaxSeconds"]
        ):
            raise _Refusal("route.bad_fallback", f"{at}.retryAfterSeconds")
        return {"action": "unavailable", "retryAfterSeconds": raw["retryAfterSeconds"]}
    raise _Refusal("route.bad_fallback", f"{at}.action")


_ROUTE_SETTINGS_FIELDS = [
    "route",
    "source",
    "sensitive",
    "enforce",
    "timeoutMs",
    "onFailure",
    "fallback",
]


def read_route_settings(body: object) -> Reading:
    """One route's settings (D64): its time, what happens on failure, and whether it enforces."""

    def read() -> dict[str, Any]:
        if not is_record(body):
            raise _Refusal("policy.not_an_object", "route")
        assert isinstance(body, dict)
        _only(body, _ROUTE_SETTINGS_FIELDS, "route")
        _need(body, _ROUTE_SETTINGS_FIELDS, "route")
        if not _text(body["route"], _P["routeMaxLength"]):
            raise _Refusal("route.bad_route", "route.route")
        if body["source"] is not None and not K.POLICY_ID.test(body["source"]):
            raise _Refusal("policy.bad_condition_value", "route.source")
        if not isinstance(body["sensitive"], bool) or not isinstance(body["enforce"], bool):
            raise _Refusal("policy.bad_condition_value", "route")
        if not _in_range(body["timeoutMs"], _P["timeoutMinMs"], _P["timeoutMaxMs"]):
            raise _Refusal("route.bad_timeout", "route.timeoutMs")
        on_failure = body["onFailure"]
        if not isinstance(on_failure, str) or on_failure not in _P["failureModes"]:
            raise _Refusal("route.bad_fallback", "route.onFailure")
        fallback = None
        if on_failure == "fallback":
            fallback = _read_fallback(body["fallback"])
        elif body["fallback"] is not None:
            raise _Refusal("route.bad_fallback", "route.fallback")
        return {
            "route": body["route"],
            "source": body["source"],
            "sensitive": body["sensitive"],
            "enforce": body["enforce"],
            "timeoutMs": body["timeoutMs"],
            "onFailure": on_failure,
            "fallback": fallback,
        }

    return _reading(read)


# --- the policy match (plan 07 C4) and which policy decides (C7, D185) -------

_ALLOW: dict[str, Any] = {"action": "allow"}
_MISSING = object()


def _present(v: object) -> bool:
    return v is not None and v is not _MISSING


def _value_of(field: str, r: dict[str, Any], route: dict[str, Any]) -> object:
    """The value a field has on this result and route; ``_MISSING`` when it has none."""

    def got(d: dict[str, Any], key: str) -> object:
        v = d.get(key)
        return _MISSING if v is None else v

    if field == "class":
        return got(r, "class")
    if field == "basis":
        return got(r, "basis")
    if field == "unassigned_reason":
        return got(r, "unassignedReason")
    if field == "agent":
        return _MISSING if r.get("agentNameBasis") == "withheld" else got(r, "agentEntryId")
    if field == "agent_kind":
        return got(r, "agentKind")
    if field == "agent_category":
        # A withheld name names no entry (D37), so it has no entry's category.
        return _MISSING if r.get("agentNameBasis") == "withheld" else got(r, "agentCategory")
    if field == "agent_name_basis":
        return got(r, "agentNameBasis")
    if field == "agent_named":
        has_agent = r.get("class") != "unassigned" and any(
            _present(r.get(k)) for k in ("agentEntryId", "agentKind", "agentNameBasis")
        )
        if r.get("class") in _R["automatedClasses"] or has_agent:
            return _present(r.get("agentEntryId")) and r.get("agentNameBasis") != "withheld"
        return _MISSING
    if field == "challenge_passed":
        return r.get("challengePassed", _MISSING)
    if field == "level":
        # Only a person's result has a level; one with none reads as High (plan 22 C7).
        if r.get("class") in _R["leveledClasses"]:
            return r.get("level") or "high"
        return _MISSING
    if field == "route":
        return route.get("route", _MISSING)
    if field == "route_kind":
        return route.get("routeKind", _MISSING)
    if field == "method":
        return got(route, "method")
    if field == "source":
        return got(route, "source")
    if field == "sensitive":
        return route.get("sensitive", _MISSING)
    return _MISSING


def _holds(c: dict[str, Any], r: dict[str, Any], route: dict[str, Any]) -> bool:
    v = _value_of(c["field"], r, route)
    if v is _MISSING:
        return False
    return same(c["value"], v) if c["op"] == "equals" else includes(c["values"], v)


def match_policy(policy: dict[str, Any], result: dict[str, Any], route: dict[str, Any]) -> dict[str, Any]:
    """The match of one policy on one result and route (B1). Pure."""
    if not all(_holds(c, result, route) for c in policy["where"]):
        return {"applies": False}
    for rule in policy["rules"]:
        if all(_holds(c, result, route) for c in rule["when"]):
            return {"applies": True, "by": "rule", "ruleId": rule["id"], "action": rule["then"]}
    if result.get("class") == "unassigned":
        return {"applies": True, "by": "on_unassigned", "ruleId": None, "action": policy["onUnassigned"]}
    return {"applies": True, "by": "default", "ruleId": None, "action": dict(_ALLOW)}


def reading_for(
    policy: dict[str, Any], own: dict[str, Any], borrowed: dict[str, Any] | None
) -> tuple[dict[str, Any], str]:
    """The result one policy reads (D317) and which: ``own``, or ``borrowed`` with basis ``borrowed``."""
    # An Unassigned result whose evidence did not conflict, or a person given on context alone (D357's Q8).
    borrows = (own.get("class") == "unassigned" and own.get("unassignedReason") != "conflict") or (
        own.get("contextAlone") is True and own.get("class") in _R["leveledClasses"]
    )
    if policy.get("readBorrowed") is not True or not borrowed or not borrows:
        return own, "own"
    withheld = borrowed.get("agentNameBasis") == "withheld"
    level = {"level": borrowed["level"]} if borrowed.get("level") else {}
    return (
        {
            "class": borrowed["class"],
            "basis": "borrowed",
            "unassignedReason": None,
            "agentEntryId": None if withheld else borrowed.get("agentEntryId"),
            "agentKind": borrowed.get("agentKind"),
            "agentCategory": None if withheld else borrowed.get("agentCategory"),
            "agentNameBasis": borrowed.get("agentNameBasis"),
            # A step-up passed in the session stays the own result's (D135).
            "challengePassed": own.get("challengePassed", False),
            **level,
        },
        "borrowed",
    )


def decide_policies(
    policies: list[dict[str, Any]],
    result: dict[str, Any],
    route: dict[str, Any],
    borrowed: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The one enforcing policy that decides, in the app's order, and each previewing one's would-have.

    Each policy reads its own result, or the class the session lent where it asks for one (D317).
    """
    decided: dict[str, Any] | None = None
    would_have: list[dict[str, Any]] = []
    for p in policies:
        reading, read = reading_for(p, result, borrowed)
        if p["state"] == "preview":
            would_have.append(
                {
                    "policyId": p["id"],
                    "policyVersion": p["version"],
                    "match": match_policy(p, reading, route),
                    "read": read,
                }
            )
            continue
        if p["state"] != "enforce" or decided is not None:
            continue
        m = match_policy(p, reading, route)
        if m["applies"] and m["by"] in ("rule", "on_unassigned"):
            decided = {
                "policyId": p["id"],
                "policyVersion": p["version"],
                "by": m["by"],
                "ruleId": m["ruleId"],
                "action": m["action"],
                "read": read,
                "wouldHave": would_have,
            }
    return decided or {
        "policyId": None,
        "policyVersion": None,
        "by": None,
        "ruleId": None,
        "action": dict(_ALLOW),
        "read": None,
        "wouldHave": would_have,
    }


def _level_readable(level: object) -> bool:
    """No level, or one of the levels (plan 22 C8): a word this reader does not know is never guessed."""
    return level is None or level in _R["levels"]


def _level_of(cls: object, level: object, context_alone: object = None) -> dict[str, Any]:
    """A level as the match holds it: only on Human and Human + AI, and only a known one; and
    whether it was given on context alone, only beside it (plan 22 D2)."""
    if cls not in _R["leveledClasses"] or level not in _R["levels"]:
        return {}
    return {"level": level, **({"contextAlone": True} if context_alone is True else {})}


def match_result_of_decision(r: dict[str, Any]) -> dict[str, Any] | None:
    """The result a decision answer carries, as the match reads it; None for an open value (D68)."""
    if (
        r.get("class") not in _R["classes"]
        or r.get("basis") not in _R["bases"]
        or not _level_readable(r.get("level"))
    ):
        return None
    agent = r.get("agent") or {}
    withheld = agent.get("nameBasis") == "withheld"
    return {
        "class": r["class"],
        "basis": r["basis"],
        "unassignedReason": r.get("unassignedReason"),
        "agentEntryId": None if withheld else agent.get("entryId"),
        "agentKind": agent.get("kind"),
        "agentCategory": None if withheld else agent.get("category"),
        "agentNameBasis": agent.get("nameBasis"),
        "challengePassed": r.get("challengePassed") is True,
        **_level_of(r["class"], r.get("level"), r.get("contextAlone")),
    }


def _definite(cls: object) -> bool:
    """A class a session view can be taken from: any but Unassigned (D222)."""
    return isinstance(cls, str) and cls in _R["classes"] and cls != "unassigned"


def borrowed_of_decision(b: object) -> dict[str, Any] | None:
    """The borrowed class a decision answer carries, as the match reads it (D317); None when none."""
    if not is_record(b):
        return None
    assert isinstance(b, dict)
    if (
        not _definite(b.get("class"))
        or not isinstance(b.get("sourceId"), str)
        or not b["sourceId"]
        or not _level_readable(b.get("level"))
    ):
        return None
    agent = b.get("agent") or {}
    return {
        "class": b["class"],
        "agentEntryId": agent.get("entryId"),
        "agentKind": agent.get("kind"),
        "agentCategory": agent.get("category"),
        "agentNameBasis": agent.get("nameBasis"),
        "sourceId": b["sourceId"],
        **_level_of(b["class"], b.get("level")),
    }


def borrowed_of_token(b: object) -> dict[str, Any] | None:
    """The borrowed class a verified token carries, as the match reads it (D317); None when none."""
    if not is_record(b):
        return None
    assert isinstance(b, dict)
    return {
        "class": b["class"],
        "agentEntryId": b.get("agent"),
        "agentKind": b.get("kind"),
        "agentCategory": b.get("category"),
        "agentNameBasis": b.get("name"),
        "sourceId": b["source"],
        **_level_of(b["class"], b.get("level")),
    }


def match_result_of_token(t: dict[str, Any], challenge_passed: bool = False) -> dict[str, Any]:
    """The result a verified token carries, as the match reads it (plan 07 E2; D62)."""
    return {
        "class": t["class"],
        "basis": t["basis"],
        "unassignedReason": t.get("unassigned"),
        "agentEntryId": t.get("agent"),
        "agentKind": t.get("kind"),
        "agentCategory": t.get("category"),
        "agentNameBasis": t.get("name"),
        "challengePassed": challenge_passed or t.get("challengePassed") is True,
        **_level_of(t["class"], t.get("level"), t.get("contextAlone")),
    }


# --- an action taken from a held result (plan 10 C8) ---------------------------

_HELD = K.HELD_DECISION
_HELD_ID = re.compile(_HELD["idPattern"])
_HELD_TEXT_MAX = 100


def held_decision_facts_of(
    id: str, route: str, route_kind: str, result: dict[str, Any], decision: dict[str, Any]
) -> dict[str, Any] | None:
    """What the SDK puts on the event for an action it took from a held result (D398 point 13).

    None when there is nothing to record: a review (the decision service opens those) or a held
    result the record cannot say. Held to ``fixtures/held-decisions.json`` with the Node SDK.
    """
    raw = decision.get("action") or {}
    name = raw.get("action")
    if name not in _HELD["actions"]:
        return None
    if name == "rate_limit":
        per = raw.get("perMinute")
        if not _in_range(per, _P["rateLimitMinPerMinute"], _P["rateLimitMaxPerMinute"]):
            return None
        action: dict[str, Any] = {"action": "rate_limit", "perMinute": per}
    else:
        action = {"action": name}
    cls = result.get("class")
    reason = result.get("unassignedReason") if cls == "unassigned" else None
    entry = result.get("agentEntryId")
    name_basis = result.get("agentNameBasis")
    if (
        not isinstance(id, str)
        or not _HELD_ID.fullmatch(id)
        or not isinstance(route, str)
        or not route
        or js_length(route) > _P["routeMaxLength"]
        or route_kind not in ("page", "endpoint")
        or cls not in _R["classes"]
        or result.get("basis") not in _R["bases"]
        or (cls == "unassigned") != (reason in _R["unassignedReasons"])
        or not (entry is None or _text(entry, _HELD_TEXT_MAX))
        or not (name_basis is None or name_basis in _R["agentNameBases"])
    ):
        return None
    policy: dict[str, Any] | None = None
    if decision.get("policyId"):
        rule = decision.get("ruleId")
        version = decision.get("policyVersion") or 1
        read = decision.get("read") or "own"
        if (
            not K.POLICY_ID.test(decision["policyId"])
            or not is_integer(version)
            or version < 1
            or not (rule is None or _text(rule, _HELD_TEXT_MAX))
            or read not in ("own", "borrowed")
        ):
            return None
        policy = {"id": decision["policyId"], "version": int(version), "ruleId": rule, "read": read}
    elif name != "allow":
        return None
    return {
        "id": id,
        "route": route,
        "routeKind": route_kind,
        "result": {
            "class": cls,
            "basis": result["basis"],
            "unassignedReason": reason,
            "agentEntryId": entry,
            "agentNameBasis": name_basis,
        },
        "policy": policy,
        "action": action,
    }


# --- the decision answer (plan 07 D1) ----------------------------------------

_D = K.DECISION


def _open_text(v: object) -> bool:
    return (
        isinstance(v, str)
        and len(v) > 0
        and js_length(v) <= _D["textMaxLength"]
        and not has_control(v)
    )


def _decision_id(v: object) -> bool:
    return K.DECISION_ID.test(v)


def _positive_integer(v: object) -> bool:
    return is_integer(v) and v > 0  # type: ignore[operator]


def _answer_action(v: object) -> dict[str, Any] | None:
    if not is_record(v) or not _open_text(v.get("action")):  # type: ignore[union-attr]
        return None
    assert isinstance(v, dict)
    out: dict[str, Any] = {"action": v["action"]}
    if "perMinute" in v:
        if not _positive_integer(v["perMinute"]):
            return None
        out["perMinute"] = v["perMinute"]
    if "reviewId" in v:
        if not _decision_id(v["reviewId"]):
            return None
        out["reviewId"] = v["reviewId"]
    if "expiresAt" in v:
        if not parses_as_date(v["expiresAt"]):
            return None
        out["expiresAt"] = v["expiresAt"]
    if "retryAfterSeconds" in v:
        if not _positive_integer(v["retryAfterSeconds"]):
            return None
        out["retryAfterSeconds"] = v["retryAfterSeconds"]
    return out


def _policy_ref(v: object) -> dict[str, Any] | None | Literal[False]:
    """A policy reference; None for JSON null; False when it is not one."""
    if v is None:
        return None
    if not is_record(v):
        return False
    assert isinstance(v, dict)
    pid = v.get("id")
    if not isinstance(pid, str) or len(pid) == 0 or js_length(pid) > 100:
        return False
    rule = v.get("ruleId", _MISSING)
    if not _positive_integer(v.get("version")) or not (rule is None or isinstance(rule, str)):
        return False
    out: dict[str, Any] = {"id": pid, "version": v["version"], "ruleId": rule}
    # Which result it read (D317); absent from answers before it.
    if v.get("read") in ("own", "borrowed"):
        out["read"] = v["read"]
    return out


def _answer_borrowed(v: object) -> dict[str, Any] | None:
    """The answer's borrowed class (D317): None when absent or not one; never the answer."""
    if not is_record(v):
        return None
    assert isinstance(v, dict)
    if not _open_text(v.get("class")) or not _decision_id(v.get("sourceId")):
        return None
    out: dict[str, Any] = {"class": v["class"], "sourceId": v["sourceId"]}
    if "level" in v:
        # A lending result's level (plan 22 C8): text or null; a broken one drops the borrowed class.
        if not (v["level"] is None or _open_text(v["level"])):
            return None
        out["level"] = v["level"]
    if "agent" in v:
        a = v["agent"]
        if (
            not is_record(a)
            or not (a.get("entryId", _MISSING) is None or _open_text(a.get("entryId")))
            or not _open_text(a.get("nameBasis"))
            or not (a.get("kind", _MISSING) is None or _open_text(a.get("kind")))
            or not ("category" not in a or a["category"] is None or _open_text(a["category"]))
        ):
            return None
        out["agent"] = {"entryId": a["entryId"], "nameBasis": a["nameBasis"], "kind": a["kind"]}
        if "category" in a:
            out["agent"]["category"] = a["category"]
    return out


def _answer_result(v: object) -> dict[str, Any] | None:
    v = upgrade_legacy_result_fields(v)
    if not is_record(v):
        return None
    assert isinstance(v, dict)
    if not _open_text(v.get("class")) or not _open_text(v.get("basis")):
        return None
    reasons = v.get("reasons")
    if not isinstance(reasons, list) or not all(isinstance(r, str) for r in reasons):
        return None
    versions = v.get("versions")
    if not is_record(versions) or not all(
        isinstance(versions.get(s), str) for s in _R["versionStamps"]  # type: ignore[union-attr]
    ):
        return None
    if not isinstance(v.get("challengePassed"), bool):
        return None
    position = v.get("addressPosition", _MISSING)
    if not (position is None or _open_text(position)):
        return None
    assert isinstance(versions, dict)
    out: dict[str, Any] = {
        "class": v["class"],
        "basis": v["basis"],
        "reasons": list(reasons),
        "versions": {s: versions[s] for s in _R["versionStamps"]},
        "challengePassed": v["challengePassed"],
        "addressPosition": position,
    }
    if "unassignedReason" in v:
        if not _open_text(v["unassignedReason"]):
            return None
        out["unassignedReason"] = v["unassignedReason"]
    if "level" in v:
        # A Human or Human + AI result's level (plan 22 C8): text or null, else no answer.
        if not (v["level"] is None or _open_text(v["level"])):
            return None
        out["level"] = v["level"]
    if "contextAlone" in v:
        # Given on context alone (plan 22 D2): a boolean, else no answer.
        if not isinstance(v["contextAlone"], bool):
            return None
        out["contextAlone"] = v["contextAlone"]
    if "agent" in v:
        a = v["agent"]
        if (
            not is_record(a)
            or not (a.get("entryId", _MISSING) is None or _open_text(a.get("entryId")))
            or not _open_text(a.get("nameBasis"))
            or not (a.get("kind", _MISSING) is None or _open_text(a.get("kind")))
            or not ("category" not in a or a["category"] is None or _open_text(a["category"]))
        ):
            return None
        out["agent"] = {"entryId": a["entryId"], "nameBasis": a["nameBasis"], "kind": a["kind"]}
        if "category" in a:
            out["agent"]["category"] = a["category"]
    return out


def read_decision_answer(value: object) -> dict[str, Any] | None:
    """An answer from ``/v1/decision``; None when it is not one. An open value is kept as text (D68)."""
    if not is_record(value):
        return None
    assert isinstance(value, dict)
    status, decision_id = value.get("status"), value.get("decisionId")
    if not _open_text(status) or not _decision_id(decision_id):
        return None
    if status != "decided":
        return {"status": status, "decisionId": decision_id}
    result = _answer_result(value.get("result"))
    policy = _policy_ref(value.get("policy", _MISSING))
    action = _answer_action(value.get("action"))
    if result is None or policy is False or action is None or not isinstance(value.get("fallback"), bool):
        return None
    would = value.get("wouldHave")
    if not isinstance(would, list):
        return None
    would_have = []
    for w in would:
        ref = (
            _policy_ref({"id": w.get("policyId"), "version": w.get("version"), "ruleId": w.get("ruleId", _MISSING)})
            if is_record(w)
            else False
        )
        a = _answer_action(w.get("action")) if is_record(w) else None
        if not ref or a is None:
            return None
        would_have.append(
            {"policyId": ref["id"], "version": ref["version"], "ruleId": ref["ruleId"], "action": a}
        )
    out: dict[str, Any] = {
        "status": status,
        "decisionId": decision_id,
        "result": result,
        "policy": policy,
        "action": action,
        "wouldHave": would_have,
        "fallback": value["fallback"],
    }
    borrowed = _answer_borrowed(value.get("borrowed"))
    if borrowed is not None:
        out["borrowed"] = borrowed
    return out


def is_known_action(action: str) -> bool:
    return action in _D["actions"]


# --- the policy copy (plan 07 E1) ---------------------------------------------

_PC = K.POLICY_COPY


def copy_applies_no_policy(copy: dict[str, Any]) -> bool:
    """Paused, not enforcing, or a status this SDK does not know."""
    return copy.get("status") != "active"


def read_policy_copy(value: object) -> dict[str, Any] | None:
    """A copy read from JSON, or None when any part of it is not one."""
    if not is_record(value):
        return None
    assert isinstance(value, dict)
    version, app_id, source = value.get("version"), value.get("appId"), value.get("source", _MISSING)
    status, policies, routes = value.get("status"), value.get("policies"), value.get("routes")
    agent_list, key_sets = value.get("agentList"), value.get("keySets")
    if (
        not K.COPY_VERSION.test(version)
        or not isinstance(app_id, str)
        or not 0 < js_length(app_id) <= 64
        or not (source is None or (isinstance(source, str) and 0 < js_length(source) <= 64))
        or not isinstance(status, str)
        or not 0 < js_length(status) <= 32
        or not isinstance(agent_list, str)
        or not isinstance(policies, list)
        or len(policies) > _PC["maxPolicies"]
        or not isinstance(routes, list)
        or len(routes) > _PC["maxRoutes"]
        or not isinstance(key_sets, list)
        or len(key_sets) > _PC["maxKeySets"]
    ):
        return None
    out_policies = []
    last = 0
    for raw in policies:
        p = upgrade_legacy_policy(raw)
        if (
            not is_record(p)
            or not isinstance(p.get("id"), str)
            or not (is_integer(p.get("version")) and p["version"] >= 1)
            or not (is_integer(p.get("position")) and p["position"] > last)
            or p.get("state") not in ("preview", "enforce")
        ):
            return None
        read = read_policy_draft(
            {
                "name": p["id"],
                "state": p["state"],
                "where": p.get("where"),
                "rules": p.get("rules"),
                "onUnassigned": p.get("onUnassigned"),
                **({"readBorrowed": p["readBorrowed"]} if "readBorrowed" in p else {}),
            },
            allow_human_conditions=True,
            # A copy carries what was saved; every reader takes a category (plan 17 S6).
            allow_category_conditions=True,
        )
        if not read["ok"]:
            return None
        last = p["position"]
        v = read["value"]
        out_policies.append(
            {
                "id": p["id"],
                "version": p["version"],
                "position": p["position"],
                "state": p["state"],
                "where": v["where"],
                "rules": v["rules"],
                "onUnassigned": v["onUnassigned"],
                **({"readBorrowed": True} if v.get("readBorrowed") else {}),
            }
        )
    out_routes = []
    for r in routes:
        read = read_route_settings(r)
        if not read["ok"]:
            return None
        out_routes.append(read["value"])
    out_keys = []
    for k in key_sets:
        url = k.get("url") if is_record(k) else None
        keys = k.get("keys") if is_record(k) else None
        if (
            not isinstance(url, str)
            or not (url.startswith("http://") or url.startswith("https://"))
            or not isinstance(keys, list)
            or not all(is_record(x) for x in keys)
        ):
            return None
        out_keys.append({"url": url, "keys": keys})
    return {
        "version": version,
        "appId": app_id,
        "source": source,
        "status": status,
        "policies": out_policies,
        "routes": out_routes,
        "agentList": agent_list,
        "keySets": out_keys,
    }


# --- the result token (plan 05 C2; D62) ---------------------------------------

_T = K.TOKEN
_B64URL_TEXT = K.Pattern("^[A-Za-z0-9_-]*$")


def base64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def base64url_decode(text: object) -> bytes | None:
    """Unpadded base64url; None unless the text is the one encoding of its bytes."""
    if not isinstance(text, str) or not _B64URL_TEXT.test(text) or len(text) % 4 == 1:
        return None
    try:
        out = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        return None
    return out if base64url_encode(out) == text else None


def source_key_code(sha256_of_public_key: bytes) -> str:
    """The source a token is bound to: the first 16 bytes of the key's SHA-256."""
    if len(sha256_of_public_key) < _T["sourceKeyCodeBytes"]:
        raise ValueError("a SHA-256 digest has 32 bytes")
    return base64url_encode(sha256_of_public_key[: _T["sourceKeyCodeBytes"]])


def is_reason_code(value: object) -> bool:
    if not isinstance(value, str) or js_length(value) > _R["codeMaxLength"]:
        return False
    if not K.CODE_SHAPE.test(value) or value in _R["retiredCodes"]:
        return False
    parts = value.split(".")
    tier = parts[1] if len(parts) > 1 else ""
    return parts[0] == "rule" and (tier in _R["factTiers"] or tier == "unknown")


def _is_seconds(v: object) -> bool:
    return is_safe_integer(v) and v > 0  # type: ignore[operator]


def _token_result(v: object) -> dict[str, Any] | None:
    v = upgrade_legacy_token_result(v)
    if not is_record(v):
        return None
    assert isinstance(v, dict)
    known = {
        "class",
        "basis",
        "unassigned",
        "agent",
        "name",
        "kind",
        "category",
        "level",
        "contextAlone",
        "challengePassed",
        "reasons",
        "ruleSet",
        "borrowed",
    }
    if any(k not in known for k in v):
        return None
    # A borrowed class is only an Unassigned result's, and never a conflict's (D317).
    borrowed = _token_borrowed(v["borrowed"]) if "borrowed" in v else _MISSING
    if borrowed is None or (
        borrowed is not _MISSING and (v.get("class") != "unassigned" or v.get("unassigned") == "conflict")
    ):
        return None
    cls, basis = v.get("class"), v.get("basis")
    if cls not in _R["classes"] or basis not in _R["bases"]:
        return None
    if cls == "unassigned":
        if v.get("unassigned") not in _R["unassignedReasons"]:
            return None
    elif "unassigned" in v:
        return None
    if "agent" in v or "name" in v:
        withheld = v.get("name") == "withheld" and "agent" not in v
        if cls not in _R["automatedClasses"] or (
            not withheld
            and (
                not K.AGENT_ENTRY_ID.test(v.get("agent"))
                or v.get("name") not in _R["agentNameBases"]
                or v.get("name") == "withheld"
            )
        ):
            return None
    # A level is only a person's (plan 22 C8).
    if "level" in v and (cls not in _R["leveledClasses"] or v["level"] not in _R["levels"]):
        return None
    # Given on context alone: said only as true, and only beside a level (plan 22 D2).
    if "contextAlone" in v and (v["contextAlone"] is not True or "level" not in v):
        return None
    if "challengePassed" in v and v["challengePassed"] is not True:
        return None
    if "kind" in v and (cls not in _R["automatedClasses"] or v["kind"] not in _R["agentKinds"]):
        return None
    # A category is the named entry's (plan 17 S5): never without "agent".
    if "category" in v and ("agent" not in v or v["category"] not in _R["agentCategories"]):
        return None
    reasons = v.get("reasons")
    if (
        not isinstance(reasons, list)
        or len(reasons) > _T["maxReasons"]
        or not all(is_reason_code(r) for r in reasons)
    ):
        return None
    rule_set = v.get("ruleSet")
    if not isinstance(rule_set, str) or (rule_set != "unknown" and not K.RULE_SET_VERSION.test(rule_set)):
        return None
    out: dict[str, Any] = {"class": cls, "basis": basis}
    for k in ("unassigned", "agent", "name", "kind", "category", "level"):
        if k in v:
            out[k] = v[k]
    if v.get("contextAlone") is True:
        out["contextAlone"] = True
    if v.get("challengePassed") is True:
        out["challengePassed"] = True
    out["reasons"] = list(reasons)
    out["ruleSet"] = rule_set
    if borrowed is not _MISSING:
        out["borrowed"] = borrowed
    return out


def _token_borrowed(v: object) -> dict[str, Any] | None:
    """A borrowed class's shape, checked as an agent is; None when it is not one."""
    if not is_record(v):
        return None
    assert isinstance(v, dict)
    if any(k not in {"class", "agent", "name", "kind", "category", "level", "source"} for k in v):
        return None
    cls, source = v.get("class"), v.get("source")
    if not _definite(cls) or not isinstance(source, str) or not re.fullmatch(r"[0-9A-Za-z]{1,32}", source):
        return None
    if "agent" in v or "name" in v:
        withheld = v.get("name") == "withheld" and "agent" not in v
        if cls not in _R["automatedClasses"] or (
            not withheld
            and (
                not K.AGENT_ENTRY_ID.test(v.get("agent"))
                or v.get("name") not in _R["agentNameBases"]
                or v.get("name") == "withheld"
            )
        ):
            return None
    if "kind" in v and (cls not in _R["automatedClasses"] or v["kind"] not in _R["agentKinds"]):
        return None
    if "category" in v and ("agent" not in v or v["category"] not in _R["agentCategories"]):
        return None
    if "level" in v and (cls not in _R["leveledClasses"] or v["level"] not in _R["levels"]):
        return None
    out: dict[str, Any] = {"class": cls}
    for k in ("agent", "name", "kind", "category", "level"):
        if k in v:
            out[k] = v[k]
    out["source"] = source
    return out


def read_token_claims(v: object) -> dict[str, Any] | None:
    if not is_record(v):
        return None
    assert isinstance(v, dict)
    if any(k not in {"company", "source", "session", "issuedAt", "expiresAt", "result"} for k in v):
        return None
    if not K.COMPANY_ID.test(v.get("company")) or not K.SOURCE_KEY_CODE.test(v.get("source")):
        return None
    if "session" in v and not is_sender_id(v["session"]):
        return None
    issued, expires = v.get("issuedAt"), v.get("expiresAt")
    if not _is_seconds(issued) or not _is_seconds(expires) or expires <= issued:  # type: ignore[operator]
        return None
    result = _token_result(v.get("result"))
    if result is None:
        return None
    out: dict[str, Any] = {"company": v["company"], "source": v["source"]}
    if "session" in v:
        out["session"] = v["session"]
    out.update({"issuedAt": issued, "expiresAt": expires, "result": result})
    return out


def _ascii_text(data: bytes) -> str | None:
    if any(b < 0x20 or b > 0x7E for b in data):
        return None
    return data.decode("ascii")


def read_result_token(token: object) -> dict[str, Any]:
    """The token's parts: ``{ok, keyId, signingInput, signature, claims}`` or ``{ok: False, problem}``."""
    if not isinstance(token, str):
        return {"ok": False, "problem": "malformed"}
    if js_length(token) > _T["maxLength"]:
        return {"ok": False, "problem": "too_long"}
    parts = token.split(".")
    if len(parts) < 4 or parts[0] != _T["version"]:
        return {"ok": False, "problem": "malformed"}
    sig_text, claims_text = parts[-1], parts[-2]
    key_id = ".".join(parts[1:-2])
    if not K.KEY_ID.test(key_id):
        return {"ok": False, "problem": "malformed"}
    signature = base64url_decode(sig_text)
    claims_bytes = base64url_decode(claims_text)
    if signature is None or len(signature) != _T["signatureBytes"] or claims_bytes is None:
        return {"ok": False, "problem": "malformed"}
    text = _ascii_text(claims_bytes)
    if text is None:
        return {"ok": False, "problem": "malformed"}
    try:
        parsed = json_loads(text)
    except ValueError:
        return {"ok": False, "problem": "malformed"}
    claims = read_token_claims(parsed)
    if claims is None:
        return {"ok": False, "problem": "malformed"}
    return {
        "ok": True,
        "keyId": key_id,
        "signingInput": f"{_T['version']}.{key_id}.{claims_text}",
        "signature": signature,
        "claims": claims,
    }


SignatureCheck = Callable[[str, str, bytes], Literal["valid", "invalid", "unknown_key"]]


def verify_result_token(
    token: object,
    *,
    check_signature: SignatureCheck,
    source: str,
    now_ms: float,
    company: str | None = None,
) -> dict[str, Any]:
    """``{ok: True, claims, keyId}`` or ``{ok: False, problem}``, as the contract decides it."""
    read = read_result_token(token)
    if not read["ok"]:
        return read
    sig = check_signature(read["keyId"], read["signingInput"], read["signature"])
    if sig == "unknown_key":
        return {"ok": False, "problem": "unknown_key"}
    if sig != "valid":
        return {"ok": False, "problem": "bad_signature"}
    c = read["claims"]
    if c["expiresAt"] - c["issuedAt"] > _T["lifetimeSeconds"]:
        return {"ok": False, "problem": "lifetime_too_long"}
    now = math.floor(now_ms / 1000)
    if c["issuedAt"] > now + _T["clockSkewSeconds"]:
        return {"ok": False, "problem": "not_yet_valid"}
    if now >= c["expiresAt"]:
        return {"ok": False, "problem": "expired"}
    if company is not None and c["company"] != company:
        return {"ok": False, "problem": "wrong_company"}
    if c["source"] != source:
        return {"ok": False, "problem": "wrong_source"}
    return {"ok": True, "claims": c, "keyId": read["keyId"]}


def read_token_key_set(value: object) -> dict[str, Any] | None:
    """The token keys from ``/v1/token-keys``: at most two Ed25519 public keys, no private part."""
    if not is_record(value) or not isinstance(value.get("keys"), list):  # type: ignore[union-attr]
        return None
    assert isinstance(value, dict)
    if len(value["keys"]) > _T["keySetMaxKeys"]:
        return None
    keys: list[dict[str, str]] = []
    for k in value["keys"]:
        if (
            not is_record(k)
            or "d" in k
            or k.get("kty") != "OKP"
            or k.get("crv") != "Ed25519"
            or not K.KEY_ID.test(k.get("kid"))
            or any(seen["kid"] == k.get("kid") for seen in keys)
        ):
            return None
        x = base64url_decode(k.get("x"))
        if x is None or len(x) != 32:
            return None
        keys.append({"kid": k["kid"], "kty": "OKP", "crv": "Ed25519", "x": k["x"]})
    return {"keys": keys}


# --- the tag's session cookie (plan 05 D2; D123) ------------------------------

_SECONDS_TEXT = K.Pattern("^[0-9]{1,11}$")


def read_session_cookie(value: object, now_ms: float) -> dict[str, Any] | None:
    """``{sessionId, lastActivityMs}`` from ``ac_session``; None when absent, malformed or idle."""
    if not isinstance(value, str) or js_length(value) > K.SESSION["senderIdMaxLength"] + 12:
        return None
    dot = value.rfind(".")
    if dot < 0:
        return None
    session_id, seconds = value[:dot], value[dot + 1 :]
    if not is_sender_id(session_id) or not _SECONDS_TEXT.test(seconds):
        return None
    last = int(seconds) * 1000
    idle_ms = K.SESSION["idleMinutes"] * 60_000
    if last > now_ms + 60_000 or now_ms - last >= idle_ms:
        return None
    return {"sessionId": session_id, "lastActivityMs": last}


# --- a review's status (plan 07 F1) -------------------------------------------


def read_review_status(value: object) -> dict[str, Any] | None:
    if not is_record(value):
        return None
    assert isinstance(value, dict)

    def time(t: object) -> bool:
        return K.EVENT_TIME.test(t) and parses_as_date(t)

    outcome = value.get("outcome", _MISSING)
    closed = value.get("closedAt", _MISSING)
    state = value.get("state")
    if (
        not K.SENDER_ID.test(value.get("reviewId"))
        or state not in K.REVIEW["states"]
        or not (outcome is None or outcome in _P["reviewExpiryOutcomes"])
        or not time(value.get("expiresAt"))
        or not (closed is None or time(closed))
    ):
        return None
    if (state == "waiting") != (outcome is None):
        return None
    return {
        "reviewId": value["reviewId"],
        "state": state,
        "outcome": outcome,
        "expiresAt": value["expiresAt"],
        "closedAt": closed,
    }
