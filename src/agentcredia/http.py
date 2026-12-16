"""The SDK's one way to call us: the standard library, never a third-party client (D189).

A transport is any callable ``(method, url, headers, body, timeout) -> Response``
that raises ``OSError`` (``TimeoutError`` included) when no answer came; the
tests pass their own. An answer with a 4xx or 5xx status is a ``Response``,
never an exception.
"""

from __future__ import annotations

import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Mapping

from .contract import json_loads


@dataclass
class Response:
    status: int
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""
    # Every Set-Cookie of the answer, which a mapping of headers cannot hold apart.
    set_cookies: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def header(self, name: str) -> str | None:
        lower = name.lower()
        for k, v in self.headers.items():
            if k.lower() == lower:
                return v
        return None

    def json(self) -> object:
        """The body as JSON; None when it is not JSON."""
        try:
            return json_loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return None


Transport = Callable[[str, str, Mapping[str, str], "bytes | None", float], Response]


def with_user_agent(transport: Transport, user_agent: str) -> Transport:
    """A transport whose every call names the SDK.

    A call that set no ``user-agent`` went out as ``Python-urllib/3.x``, and an
    edge check may refuse a default: on development (25 November 2026)
    Cloudflare's Browser Integrity Check answered 403 (error 1010) to every
    call but the events send, the one call that named the SDK. A caller's own
    ``user-agent`` is kept: the tag's same-origin path passes the browser's (D173).
    """

    def send(method: str, url: str, headers: Mapping[str, str], body: bytes | None, timeout: float) -> Response:
        if any(name.lower() == "user-agent" for name in headers):
            return transport(method, url, headers, body, timeout)
        return transport(method, url, {**headers, "user-agent": user_agent}, body, timeout)

    return send


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # A key is never sent on to another host: a redirect is an answer, not a hop.
    def redirect_request(self, *args: object, **kwargs: object) -> None:  # type: ignore[override]
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def urllib_transport(
    method: str, url: str, headers: Mapping[str, str], body: bytes | None, timeout: float
) -> Response:
    request = urllib.request.Request(url, data=body, method=method, headers=dict(headers))
    try:
        with _opener.open(request, timeout=timeout) as res:
            return Response(res.status, dict(res.headers.items()), res.read(), res.headers.get_all("Set-Cookie") or [])
    except urllib.error.HTTPError as e:
        try:
            data = e.read()
        except OSError:
            data = b""
        return Response(
            e.code,
            dict(e.headers.items()) if e.headers else {},
            data,
            (e.headers.get_all("Set-Cookie") or []) if e.headers else [],
        )
    except urllib.error.URLError as e:
        reason = e.reason
        raise reason if isinstance(reason, OSError) else OSError(str(reason)) from e
