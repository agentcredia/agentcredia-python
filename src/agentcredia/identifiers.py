"""The customer's own identifiers and a declaration (plan 07 G7; D113, D137, D179, D42, D162).

The customer's code may say, for a request, its own account ID, its own
session ID and its request ID. The account and session IDs never leave the
customer's runtime: each becomes a one-way code, HMAC-SHA-256 keyed with
``identifier_secret`` over ``what`` and the ID separated by a NUL, in
base64url, as the Node SDK makes it, and only the code is sent. Without the
secret they are not sent. The request ID is sent as given when it has the
shape of one. The contract's shared fixtures hold both SDKs to the same
codes (``fixtures/customer-ids.json``, ``fixtures/declarations.json``).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from typing import Any

from . import _constants as K
from .contract import js_length

_REQUEST_ID = K.Pattern(K.CUSTOMER["requestIdPattern"])
_FEATURE = K.Pattern(K.DECLARATION["featurePattern"])
_BY = K.DECLARATION["by"][0]


def customer_code_of(secret: str, what: str, value: str) -> str:
    """The one-way code of one of the customer's identifiers, separated by what it is."""
    mac = hmac.new(secret.encode("utf-8"), f"{what}\u0000{value}".encode("utf-8"), hashlib.sha256)
    return base64.urlsafe_b64encode(mac.digest()).rstrip(b"=").decode("ascii")


def _usable(v: Any) -> bool:
    return isinstance(v, str) and 0 < js_length(v) <= K.CUSTOMER["idMaxLength"]


def customer_facts_of(secret: str | None, ids: dict[str, Any] | None) -> dict[str, str] | None:
    """What is sent of the identifiers, or None when nothing is. Never raises."""
    if not isinstance(ids, dict):
        return None
    out: dict[str, str] = {}
    try:
        if secret and _usable(ids.get("accountId")):
            out["accountCode"] = customer_code_of(secret, "account", ids["accountId"])
        if secret and _usable(ids.get("sessionId")):
            out["sessionCode"] = customer_code_of(secret, "session", ids["sessionId"])
        request_id = ids.get("requestId")
        if isinstance(request_id, str) and _REQUEST_ID.test(request_id):
            out["requestId"] = request_id
    except Exception:
        return None
    return out or None


_ABSENT: Any = object()


def declaration_of(feature: Any = _ABSENT) -> dict[str, str] | None:
    """The declaration a call makes: none named, a feature that has the shape, or None (ignored)."""
    if feature is _ABSENT:
        return {"by": _BY}
    if isinstance(feature, str) and _FEATURE.test(feature):
        return {"by": _BY, "feature": feature}
    return None
