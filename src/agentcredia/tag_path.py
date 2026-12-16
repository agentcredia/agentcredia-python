"""The tag's same-origin path (plan 05 E2; plan 07 G11; D57, D100, D163 and its amendment).

With ``tag_path="/_ac"`` the SDK serves the browser tag's paths on the
customer's own site and passes each request on to us, as the Node SDK does:

    POST /_ac/v1/events       to the collector
    POST /_ac/v1/result       to the decision service
    POST /_ac/v1/clear-token  answered here, passed on to no one: the tag's
                              HttpOnly token cookie expired, when consent is
                              withdrawn

Only a POST on those paths, from the site's own pages (same origin), with a
body no larger than a batch. The body goes on as it came, to hosts fixed by
the SDK's configuration and never taken from the request, with headers the
SDK sets itself: the app's secret key, ``AgentCredia-Sender: tag``, the raw
network facts it sends for its own requests (so the visitor's address is
judged on our side, D10), the browser's ``User-Agent`` (D172, D173) and the
tag's own cookies, no other. Nothing else the browser sent is passed on. The
answer comes back with its status, its type and a ``Set-Cookie`` for the
tag's own cookie only (D100). ``forward`` never raises: a failure is a 502.
"""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from typing import Any, Mapping
from urllib.parse import urlsplit

from . import _constants as K
from .config import AgentCrediaConfigError
from .contract import js_length
from .http import Transport

_T = K.TAG_PATH
MAX_BODY_BYTES = K.LIMITS["maxBatchBytes"]
TIMEOUT_S = 10.0
_PATH = re.compile(r"(?:/[A-Za-z0-9._~-]+)+")
_ROUTES = (("events", K.PATHS["events"]), ("result", K.PATHS["result"]), ("clear", _T["tokenClearPath"]))


@dataclass
class TagPathAnswer:
    status: int
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""


def check_tag_path(value: Any) -> str:
    """A base path a customer may give, checked at start."""
    if not isinstance(value, str) or not _PATH.fullmatch(value[:-1] if value.endswith("/") else value):
        raise AgentCrediaConfigError(
            "tag_path is a path on your site such as '/_ac': it starts with / and holds letters, digits, '.', '_', '~' and '-'"
        )
    return value[:-1] if value.endswith("/") else value


def tag_cookies(header: str | None) -> str | None:
    """The tag's own cookies from a Cookie header, and no other."""
    if not header:
        return None
    kept = []
    for part in (p.strip() for p in header.split(";")):
        eq = part.find("=")
        if eq > 0 and part[:eq].startswith(_T["tagCookiePrefix"]):
            kept.append(part)
    return "; ".join(kept) if kept else None


def from_same_origin(headers: Mapping[str, str]) -> bool:
    """True for a request the site's own pages sent."""
    fetch_site = headers.get("sec-fetch-site")
    if fetch_site is not None:
        return fetch_site == "same-origin"
    origin, host = headers.get("origin"), headers.get("host")
    if not origin or not host:
        return False
    try:
        u = urlsplit(origin)
        if not u.scheme or not u.hostname:
            return False
        port = u.port
        default = {"http": 80, "https": 443}.get(u.scheme.lower())
        origin_host = u.hostname.lower() + ("" if port is None or port == default else f":{port}")
        return origin_host == host.split(",")[0].strip().lower()
    except ValueError:
        return False


def encode_network_header(facts: Mapping[str, Any]) -> str:
    """The network header's value for a server's raw facts: ASCII JSON, base64url (the contract's)."""
    text = json.dumps(facts, separators=(",", ":"), ensure_ascii=True)
    return base64.urlsafe_b64encode(text.encode("ascii")).decode("ascii").rstrip("=")


class TagForwarder:
    def __init__(
        self,
        base_path: str,
        secret_key: str,
        events_url: str,
        result_url: str,
        transport: Transport,
        timeout_s: float = TIMEOUT_S,
    ) -> None:
        base = check_tag_path(base_path)
        self._paths = {f"{base}{path}": name for name, path in _ROUTES}
        self._auth = f"{K.KEYS['authScheme']} {secret_key}"
        self._urls = {"events": events_url, "result": result_url}
        self._transport = transport
        self._timeout = timeout_s

    def __repr__(self) -> str:  # never the key
        return "TagForwarder()"

    def route(self, path: str | None) -> str | None:
        """Which of the tag's paths a request path is (its query ignored), or None."""
        if not isinstance(path, str):
            return None
        return self._paths.get(re.split(r"[?#]", path, maxsplit=1)[0])

    def forward(
        self, route: str, method: str, headers: Mapping[str, str], body: bytes, network: Mapping[str, Any]
    ) -> TagPathAnswer:
        """Passes one request on. ``headers`` by lower-case name. Never raises."""
        if method.upper() != "POST":
            return TagPathAnswer(405, [("allow", "POST")])
        if not from_same_origin(headers):
            return TagPathAnswer(403)
        if route == "clear":
            return TagPathAnswer(204, [("set-cookie", _T["clearedTokenCookie"]), ("cache-control", "no-store")])
        if len(body) > MAX_BODY_BYTES:
            return TagPathAnswer(413)
        out = {
            "content-type": "text/plain;charset=UTF-8",
            "authorization": self._auth,
            _T["senderHeader"]: _T["senderTag"],
            _T["networkHeader"]: encode_network_header(network),
        }
        ua = headers.get("user-agent")
        if isinstance(ua, str) and js_length(ua) <= _T["userAgentReadMaxLength"]:
            out["user-agent"] = ua
        # And its brands, where a Chromium browser sent them (plan 19 C3; D312).
        brands = headers.get(_T["secChUaHeader"])
        if isinstance(brands, str) and 0 < js_length(brands) <= _T["brandsReadMaxLength"]:
            out[_T["secChUaHeader"]] = brands
        cookies = tag_cookies(headers.get("cookie"))
        if cookies:
            out["cookie"] = cookies
        try:
            res = self._transport("POST", self._urls[route], out, body, self._timeout)
        except Exception:
            return TagPathAnswer(502)
        back = [(n, v) for n in ("content-type", "cache-control", "retry-after") if (v := res.header(n)) is not None]
        back += [("set-cookie", c) for c in res.set_cookies if c.strip().startswith(_T["tagCookiePrefix"])]
        return TagPathAnswer(res.status, back, res.body)
