"""The ASGI middleware (plan 07 G4; D186, S9): FastAPI, Starlette and any ASGI app.

It reads each HTTP request, lets the app answer, and only then queues the
request's facts, named by the route the app's router matched (``METHOD
/orders/{order_id}``); a request no route matched (a 404 with no route) is
sent as no route. The queue goes out on its own thread: the response never
waits on us.

``AgentCrediaResponse`` is how the enforcing step (``agentcredia.fastapi``)
answers for you: raised there, written here.
"""

from __future__ import annotations

import asyncio

from typing import Any, Awaitable, Callable, MutableMapping

from .actions import ActionResponse
from .client import Client
from .request import Incoming
from .tag_path import MAX_BODY_BYTES, TagForwarder, TagPathAnswer

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

SCOPE_KEY = "agentcredia"


class AgentCrediaResponse(Exception):
    """An answer the SDK writes in place of the route's: a fallback, or an action applied for you."""

    def __init__(self, response: ActionResponse) -> None:
        super().__init__(response.status)
        self.response = response


def incoming_of(scope: Scope) -> Incoming:
    """The request as the SDK reads it, read once per request and kept on the scope."""
    held = scope.get(SCOPE_KEY)
    if isinstance(held, dict) and isinstance(held.get("incoming"), Incoming):
        return held["incoming"]
    raw = scope.get("raw_path")
    path = raw.decode("latin-1") if isinstance(raw, (bytes, bytearray)) and raw else scope.get("path", "/")
    query = scope.get("query_string") or b""
    target = f"{path}?{query.decode('latin-1')}" if query else path
    pairs = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in scope.get("headers", [])]
    client = scope.get("client")
    incoming = Incoming.from_pairs(
        scope.get("method", "GET"), target, pairs, client[0] if client else None
    )
    scope.setdefault(SCOPE_KEY, {})["incoming"] = incoming
    return incoming


def route_name_of(scope: Scope) -> str | None:
    """``METHOD path`` as the router names the matched route (S10), or None."""
    route = scope.get("route")
    path = getattr(route, "path", None)
    method = scope.get("method")
    if not isinstance(path, str) or not isinstance(method, str):
        return None
    # A route inside a mounted app: its mount's prefix, without the proxy's own root path.
    root, app_root = scope.get("root_path", ""), scope.get("app_root_path")
    prefix = root[len(app_root) :] if isinstance(app_root, str) and root.startswith(app_root) else ""
    return f"{method.upper()} {prefix}{path}"


async def send_action(send: Send, response: ActionResponse) -> None:
    headers = [(k.encode("latin-1"), v.encode("latin-1")) for k, v in response.headers.items()]
    body = (response.body or "").encode("utf-8")
    if body:
        headers.append((b"content-length", str(len(body)).encode("ascii")))
    await send({"type": "http.response.start", "status": response.status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class AgentCrediaMiddleware:
    """``app.add_middleware(AgentCrediaMiddleware, client=client)``, or wrap any ASGI app."""

    def __init__(self, app: ASGIApp, client: Client | None = None, **options: Any) -> None:
        self.app = app
        self.client = client if client is not None else Client(**options)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        tag_paths = self.client.tag_paths
        route = tag_paths.route(scope.get("path")) if tag_paths is not None else None
        if tag_paths is not None and route is not None:
            await _serve_tag_path(self.client, tag_paths, route, scope, receive, send)
            return
        state = {"status": None}
        scope.setdefault(SCOPE_KEY, {})["client"] = self.client

        async def watched(message: Message) -> None:
            if message.get("type") == "http.response.start":
                state["status"] = message.get("status")
            await send(message)

        try:
            await self.app(scope, receive, watched)
        except AgentCrediaResponse as answer:
            if state["status"] is None:
                await send_action(watched, answer.response)
            else:
                raise
        finally:
            try:
                name = route_name_of(scope)
                no_route = name is None and scope.get("route") is None and state["status"] == 404
                self.client.capture(incoming_of(scope), name, no_route=no_route)
            except Exception:
                pass


async def _read_body(receive: Receive, limit: int) -> bytes | None:
    """The request's body up to ``limit`` bytes; None when it is larger (the rest is read, not kept)."""
    chunks: list[bytes] = []
    size = 0
    over = False
    while True:
        message = await receive()
        if message.get("type") != "http.request":
            return None
        part = message.get("body", b"") or b""
        size += len(part)
        if size > limit:
            over = True
            chunks.clear()
        elif not over:
            chunks.append(part)
        if not message.get("more_body"):
            return None if over else b"".join(chunks)


async def _serve_tag_path(
    client: Client, tag_paths: TagForwarder, route: str, scope: Scope, receive: Receive, send: Send
) -> None:
    """The tag's same-origin path (plan 05 E2; plan 07 G11): read, passed on off the loop, answered."""
    headers: dict[str, str] = {}
    for raw_name, raw_value in scope.get("headers") or []:
        name = raw_name.decode("latin-1").lower()
        value = raw_value.decode("latin-1")
        headers[name] = f"{headers[name]}, {value}" if name in headers else value
    declared = headers.get("content-length", "")
    too_large = declared.isdigit() and int(declared) > MAX_BODY_BYTES
    if route == "file":
        # One of the tag's files (plan 38 C2): no body is read; the fetch is off the loop.
        answer = await asyncio.to_thread(tag_paths.serve_file, scope.get("method", "GET"), scope.get("path"))
    elif (body := None if too_large else await _read_body(receive, MAX_BODY_BYTES)) is None:
        answer = TagPathAnswer(413)
    else:
        network = client.network(incoming_of(scope))
        answer = await asyncio.to_thread(
            tag_paths.forward, route, scope.get("method", "GET"), headers, body, network
        )
    try:
        await send(
            {
                "type": "http.response.start",
                "status": answer.status,
                "headers": [(k.encode("latin-1"), v.encode("latin-1")) for k, v in answer.headers],
            }
        )
        await send({"type": "http.response.body", "body": answer.body})
    except Exception:
        pass  # the browser went away: nothing to tell it
