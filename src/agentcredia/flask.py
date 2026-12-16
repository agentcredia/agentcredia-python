"""Flask: the middleware, and the enforcing step on a view (plan 07 G5; D186).

    from agentcredia.flask import AgentCredia

    agentcredia = AgentCredia(app)  # reads AGENTCREDIA_SECRET_KEY and AGENTCREDIA_SOURCE_KEY

    @app.post("/orders/<order_id>")
    @agentcredia.enforce()
    def order(order_id): ...

Each request is named by the rule Flask matched (``POST /orders/<order_id>``).
The step asks for the decision within the route's own time and keeps it on
``flask.g.agentcredia``; the route's fallback is answered for you, and with
``apply=True`` a challenge, rate limit, review or block is too. Your code
applies the action otherwise. Nothing enforces unless the route is set to
enforce, and only on a name the SDK reported.

Imported only by a Flask app: Flask is never a dependency of this package.
"""

from __future__ import annotations

import functools
import inspect
from typing import Any, Callable, TypeVar

from flask import Response, g, request

from .actions import response_for
from .client import Client, RouteDecision
from .identifiers import _ABSENT
from .wsgi import NO_ROUTE_KEY, ROUTE_KEY, AgentCrediaWSGIMiddleware, incoming_of_environ

F = TypeVar("F", bound=Callable[..., Any])


def route_name() -> str | None:
    """``METHOD rule`` for the rule Flask matched, or None."""
    rule = request.url_rule
    if rule is None:
        return None
    return f"{request.method.upper()} {rule.rule}"


def decision_of() -> RouteDecision | None:
    """The decision the enforcing step made for this request, if it ran."""
    return g.get("agentcredia")


class AgentCredia:
    def __init__(self, app: Any = None, client: Client | None = None, **options: Any) -> None:
        self.client = client if client is not None else Client(**options)
        if app is not None:
            self.init_app(app)

    def init_app(self, app: Any) -> None:
        app.wsgi_app = AgentCrediaWSGIMiddleware(app.wsgi_app, client=self.client)

        @app.before_request
        def _agentcredia_route() -> None:
            name = route_name()
            if name:
                request.environ[ROUTE_KEY] = name
            else:
                request.environ[NO_ROUTE_KEY] = True

    def identify(
        self, *, account_id: str | None = None, session_id: str | None = None, request_id: str | None = None
    ) -> None:
        """Your own identifiers for the current request (``Client.identify``): the account and
        session IDs sent only as one-way codes made with ``identifier_secret``."""
        self.client.identify(
            incoming_of_environ(request.environ), account_id=account_id, session_id=session_id, request_id=request_id
        )

    def declare(self, feature: Any = _ABSENT) -> None:
        """Your own AI feature acted on the current request (``Client.declare``; D42)."""
        self.client.declare(incoming_of_environ(request.environ), feature)

    def report_applied(self, decision_id: str, applied: bool) -> None:
        """Whether your app applied the decision's action (``Client.report_applied``; D68)."""
        self.client.report_applied(decision_id, applied)

    def report_challenge(self, outcome: str, decision_id: str | None = None) -> None:
        """The current request's step-up outcome: passed, failed or abandoned (D135)."""
        self.client.report_challenge(incoming_of_environ(request.environ), outcome, decision_id)

    def enforce(
        self,
        *,
        apply: bool = False,
        www_authenticate: str | None = None,
        status_url: Callable[[RouteDecision], str | None] | None = None,
    ) -> Callable[[F], F]:
        client = self.client

        def answered(decision: RouteDecision) -> Response | None:
            g.agentcredia = decision
            if decision.fallback or apply:
                url = status_url(decision) if status_url and decision.action.get("action") == "review" else None
                answer = response_for(decision.action, www_authenticate=www_authenticate, status_url=url)
                if answer is not None:
                    return Response(answer.body or "", status=answer.status, headers=answer.headers)
            return None

        def wrap(view: F) -> F:
            if inspect.iscoroutinefunction(view):

                @functools.wraps(view)
                async def enforced_async(*args: Any, **kwargs: Any) -> Any:
                    decision = await client.adecide(incoming_of_environ(request.environ), route_name())
                    out = answered(decision)
                    return out if out is not None else await view(*args, **kwargs)

                return enforced_async  # type: ignore[return-value]

            @functools.wraps(view)
            def enforced(*args: Any, **kwargs: Any) -> Any:
                decision = client.decide(incoming_of_environ(request.environ), route_name())
                out = answered(decision)
                return out if out is not None else view(*args, **kwargs)

            return enforced  # type: ignore[return-value]

        return wrap
