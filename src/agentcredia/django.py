"""Django: the middleware, and the enforcing step on a view (plan 07 G5; D186).

In ``settings.py``::

    MIDDLEWARE = ["agentcredia.django.AgentCrediaMiddleware", ...]
    AGENTCREDIA = {"routes": ["/api/*"], "policies": True}  # optional; keys from the environment

and on a view::

    from agentcredia.django import enforce

    @enforce()
    def order(request, order_id): ...

Each request is named by the URL pattern Django resolved (``POST
/api/orders/<str:order_id>``). The step asks for the decision within the
route's own time and keeps it on ``request.agentcredia``; the route's
fallback is answered for you, and with ``apply=True`` a challenge, rate
limit, review or block is too. Your code applies the action otherwise.

The middleware only queues the request's facts; they are sent on the SDK's
own thread, never in the response's way. Imported only by a Django project:
Django is never a dependency of this package.
"""

from __future__ import annotations

import functools
import inspect
import threading
from typing import Any, Callable, TypeVar

from django.conf import settings
from django.http import HttpRequest, HttpResponse

from .actions import response_for
from .client import Client, RouteDecision
from .identifiers import _ABSENT
from .wsgi import incoming_of_environ

F = TypeVar("F", bound=Callable[..., Any])

_lock = threading.Lock()
_client: Client | None = None


def client() -> Client:
    """The project's one client, started from ``settings.AGENTCREDIA`` on first use."""
    global _client
    with _lock:
        if _client is None:
            options = dict(getattr(settings, "AGENTCREDIA", {}) or {})
            given = options.pop("client", None)
            _client = given if isinstance(given, Client) else Client(**options)
        return _client


def use_client(c: Client | None) -> None:
    """Puts a client in place (for tests, or one built in code); None starts afresh from settings."""
    global _client
    with _lock:
        _client = c


def route_name(request: HttpRequest) -> str | None:
    """``METHOD /pattern`` for the URL pattern Django resolved, or None."""
    match = getattr(request, "resolver_match", None)
    route = getattr(match, "route", None)
    if not isinstance(route, str) or match is None:
        return None
    path = route if route.startswith("/") else f"/{route}"
    return f"{(request.method or 'GET').upper()} {path}"


def _incoming(request: HttpRequest) -> Any:
    return incoming_of_environ(request.META)


class AgentCrediaMiddleware:
    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response
        self.client = client()

    def __call__(self, request: HttpRequest) -> HttpResponse:
        tag_paths = self.client.tag_paths
        route = tag_paths.route(request.path) if tag_paths is not None else None
        if tag_paths is not None and route is not None:
            return _serve_tag_path(self.client, tag_paths, route, request)
        response = self.get_response(request)
        try:
            name = route_name(request)
            no_route = name is None and response.status_code == 404
            self.client.capture(_incoming(request), name, no_route=no_route)
        except Exception:
            pass
        return response


def _serve_tag_path(client_: Client, tag_paths: Any, route: str, request: HttpRequest) -> HttpResponse:
    """The tag's same-origin path (plan 05 E2; plan 07 G11): answered before the view, never reported."""
    from django.http import HttpResponse as Answer

    from .tag_path import MAX_BODY_BYTES, TagPathAnswer

    headers = {k.lower(): v for k, v in request.headers.items()}
    declared = headers.get("content-length", "")
    if route == "file":
        # One of the tag's files (plan 38 C2): no body is read.
        answer = tag_paths.serve_file(request.method or "GET", request.path)
    elif declared.isdigit() and int(declared) > MAX_BODY_BYTES:
        answer = TagPathAnswer(413)
    else:
        body = request.read(MAX_BODY_BYTES + 1)
        answer = (
            TagPathAnswer(413)
            if len(body) > MAX_BODY_BYTES
            else tag_paths.forward(route, request.method or "GET", headers, body, client_.network(_incoming(request)))
        )
    out = Answer(answer.body, status=answer.status)
    out.headers.pop("Content-Type", None)
    for name, value in answer.headers:
        out[name] = value  # the tag's one cookie, the token, at most
    return out


def identify(
    request: HttpRequest,
    *,
    account_id: str | None = None,
    session_id: str | None = None,
    request_id: str | None = None,
) -> None:
    """Your own identifiers for this request (``Client.identify``): the account and session
    IDs sent only as one-way codes made with ``identifier_secret``."""
    client().identify(_incoming(request), account_id=account_id, session_id=session_id, request_id=request_id)


def declare(request: HttpRequest, feature: Any = _ABSENT) -> None:
    """Your own AI feature acted on this request (``Client.declare``; D42)."""
    client().declare(_incoming(request), feature)


def report_applied(decision_id: str, applied: bool) -> None:
    """Whether your app applied the decision's action (``Client.report_applied``; D68)."""
    client().report_applied(decision_id, applied)


def report_challenge(request: HttpRequest, outcome: str, decision_id: str | None = None) -> None:
    """A step-up's outcome: passed, failed or abandoned (``Client.report_challenge``; D135)."""
    client().report_challenge(_incoming(request), outcome, decision_id)


def decision_of(request: HttpRequest) -> RouteDecision | None:
    return getattr(request, "agentcredia", None)


def enforce(
    *,
    apply: bool = False,
    www_authenticate: str | None = None,
    status_url: Callable[[RouteDecision], str | None] | None = None,
) -> Callable[[F], F]:
    def answered(request: HttpRequest, decision: RouteDecision) -> HttpResponse | None:
        request.agentcredia = decision  # type: ignore[attr-defined]
        if decision.fallback or apply:
            url = status_url(decision) if status_url and decision.action.get("action") == "review" else None
            answer = response_for(decision.action, www_authenticate=www_authenticate, status_url=url)
            if answer is not None:
                out = HttpResponse(answer.body or "", status=answer.status)
                for k, v in answer.headers.items():
                    out[k] = v
                return out
        return None

    def wrap(view: F) -> F:
        if inspect.iscoroutinefunction(view):

            @functools.wraps(view)
            async def enforced_async(request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
                decision = await client().adecide(_incoming(request), route_name(request))
                out = answered(request, decision)
                return out if out is not None else await view(request, *args, **kwargs)

            return enforced_async  # type: ignore[return-value]

        @functools.wraps(view)
        def enforced(request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
            decision = client().decide(_incoming(request), route_name(request))
            out = answered(request, decision)
            return out if out is not None else view(request, *args, **kwargs)

        return enforced  # type: ignore[return-value]

    return wrap
