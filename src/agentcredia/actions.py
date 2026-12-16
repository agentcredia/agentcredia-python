"""The responses for an action, when the SDK is asked to answer for you (plan 07 E5; D132, D148).

Your code applies the action in every other case. Block is a plain refusal;
a challenge asks for a request signature (Web Bot Auth) unless you name your
own ``WWW-Authenticate``; a review answers ``202`` with where to ask for its
outcome; a rate limit and ``unavailable`` carry ``Retry-After``.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any

from . import _constants as K
from .contract import json_dumps

CHALLENGE_LABEL = "sig1"
_NO_STORE = {"cache-control": "no-store"}


@dataclass
class ActionResponse:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None


def accept_signature(label: str = CHALLENGE_LABEL) -> str:
    return f'{label}=("@authority" "signature-agent";key="{label}");created;expires;tag="{K.DECISION["webBotAuthTag"]}"'


def _seconds(s: float) -> str:
    return str(max(1, math.ceil(s)))


def response_for(
    action: dict[str, Any],
    *,
    www_authenticate: str | None = None,
    status_url: str | None = None,
    retry_after_seconds: float | None = None,
) -> ActionResponse | None:
    """The response for a refusing action; None for allow, adapt or an action this SDK does not know."""
    name = action.get("action")
    if name == "challenge":
        if www_authenticate:
            return ActionResponse(401, {"www-authenticate": www_authenticate, **_NO_STORE})
        return ActionResponse(403, {"accept-signature": accept_signature(), **_NO_STORE})
    if name == "rate_limit":
        seconds = (
            retry_after_seconds
            if retry_after_seconds is not None
            else action.get("retryAfterSeconds") or K.DECISION["rateLimitRetryAfterSeconds"]
        )
        return ActionResponse(429, {"retry-after": _seconds(seconds), **_NO_STORE})
    if name == "review":
        headers = {"location": status_url} if status_url else {}
        headers.update(
            {"retry-after": str(K.REVIEW["pollSeconds"]), "content-type": "application/json", **_NO_STORE}
        )
        body = {"status": "pending", **({"statusUrl": status_url} if status_url else {})}
        return ActionResponse(202, headers, json_dumps(body))
    if name == "block":
        return ActionResponse(403, dict(_NO_STORE))
    if name == "unavailable":
        seconds = action.get("retryAfterSeconds") or K.DECISION["unavailableRetryAfterSeconds"]
        return ActionResponse(503, {"retry-after": _seconds(seconds), **_NO_STORE})
    return None
