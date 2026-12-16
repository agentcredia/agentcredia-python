"""FastAPI: the middleware, and the enforcing step mounted on a route (plan 07 G4; D186).

    from agentcredia.fastapi import AgentCredia

    agentcredia = AgentCredia(app)  # reads AGENTCREDIA_SECRET_KEY and AGENTCREDIA_SOURCE_KEY

    @app.post("/orders/{order_id}", dependencies=[Depends(agentcredia.enforce())])
    async def order(order_id: str, request: Request): ...

The step names the route as FastAPI matched it (``POST /orders/{order_id}``),
asks for the decision off the event loop, and keeps it on
``request.state.agentcredia``. The route's fallback is answered for you; with
``apply=True`` a challenge, rate limit, review or block is too. Your code
applies the action otherwise. Nothing enforces unless the route is set to
enforce, and the route enforces only on a name the SDK reported.

Imported only by a FastAPI app: FastAPI is never a dependency of this package.
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable

from starlette.requests import Request

from .actions import response_for
from .asgi import AgentCrediaMiddleware, AgentCrediaResponse, SCOPE_KEY, incoming_of, route_name_of
from .client import Client, RouteDecision
from .identifiers import _ABSENT


def decision_of(request: Request) -> RouteDecision | None:
    """The decision the enforcing step made for this request, if it ran."""
    return getattr(request.state, "agentcredia", None)


class AgentCredia:
    def __init__(self, app: Any = None, client: Client | None = None, **options: Any) -> None:
        self.client = client if client is not None else Client(**options)
        if app is not None:
            app.add_middleware(AgentCrediaMiddleware, client=self.client)

    def identify(
        self,
        request: Request,
        *,
        account_id: str | None = None,
        session_id: str | None = None,
        request_id: str | None = None,
    ) -> None:
        """Your own identifiers for this request (``Client.identify``): the account and
        session IDs sent only as one-way codes made with ``identifier_secret``."""
        self.client.identify(
            incoming_of(request.scope), account_id=account_id, session_id=session_id, request_id=request_id
        )

    def declare(self, request: Request, feature: Any = _ABSENT) -> None:
        """Your own AI feature acted on this request (``Client.declare``; D42)."""
        self.client.declare(incoming_of(request.scope), feature)

    def report_applied(self, decision_id: str, applied: bool) -> None:
        """Whether your app applied the decision's action (``Client.report_applied``; D68)."""
        self.client.report_applied(decision_id, applied)

    def report_challenge(self, request: Request, outcome: str, decision_id: str | None = None) -> None:
        """A step-up's outcome: passed, failed or abandoned (``Client.report_challenge``; D135)."""
        self.client.report_challenge(incoming_of(request.scope), outcome, decision_id)

    def enforce(
        self,
        *,
        apply: bool = False,
        www_authenticate: str | None = None,
        status_url: Callable[[RouteDecision], str | None] | None = None,
    ) -> Callable[[Request], Awaitable[RouteDecision]]:
        client = self.client

        async def agentcredia_enforce(request: Request) -> RouteDecision:
            decision = await client.adecide(incoming_of(request.scope), route_name_of(request.scope))
            request.state.agentcredia = decision
            if decision.fallback or apply:
                url = status_url(decision) if status_url and decision.action.get("action") == "review" else None
                response = response_for(decision.action, www_authenticate=www_authenticate, status_url=url)
                if response is not None:
                    if isinstance(request.scope.get(SCOPE_KEY), dict) and "client" in request.scope[SCOPE_KEY]:
                        raise AgentCrediaResponse(response)
                    # Without the middleware, FastAPI's own exception answers it.
                    from starlette.exceptions import HTTPException

                    raise HTTPException(response.status, response.body, response.headers)
            return decision

        return agentcredia_enforce
