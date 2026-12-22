"""The WSGI middleware (plan 07 G5; D186, S9): Flask, Django and any WSGI app.

It lets the app answer and, once the response's body has been sent and
closed, queues the request's facts. The queue goes out on the SDK's own
thread, so the response never waits on us. WSGI knows no routes: the
framework helpers (``agentcredia.flask``, ``agentcredia.django``) put the
route the router matched on the environ under ``ROUTE_KEY``, as ``METHOD
/orders/<order_id>``; a request no route matched is sent as no route.
"""

from __future__ import annotations

from http import HTTPStatus

from typing import Any, Callable, Iterable, Iterator

from .client import Client
from .request import Incoming
from .tag_path import MAX_BODY_BYTES, TagForwarder, TagPathAnswer

Environ = dict[str, Any]
StartResponse = Callable[..., Any]
WSGIApp = Callable[[Environ, StartResponse], Iterable[bytes]]

#: The route's name as the router matched it, set on the environ by a framework helper.
ROUTE_KEY = "agentcredia.route"
#: True when the framework saw no route match the request.
NO_ROUTE_KEY = "agentcredia.no_route"
_INCOMING_KEY = "agentcredia.incoming"
_CLIENT_KEY = "agentcredia.client"


def incoming_of_environ(environ: Environ) -> Incoming:
    """The request as the SDK reads it, read once per request and kept on the environ."""
    held = environ.get(_INCOMING_KEY)
    if isinstance(held, Incoming):
        return held
    raw = environ.get("RAW_URI") or environ.get("REQUEST_URI")
    if isinstance(raw, str) and raw:
        target = raw
    else:
        path = f"{environ.get('SCRIPT_NAME', '')}{environ.get('PATH_INFO', '')}" or "/"
        query = environ.get("QUERY_STRING", "")
        target = f"{path}?{query}" if query else path
    pairs: list[tuple[str, str]] = []
    for key, value in environ.items():
        if not isinstance(value, str):
            continue
        if key.startswith("HTTP_"):
            pairs.append((key[5:].replace("_", "-").lower(), value))
        elif key in ("CONTENT_TYPE", "CONTENT_LENGTH") and value:
            pairs.append((key.replace("_", "-").lower(), value))
    incoming = Incoming.from_pairs(
        str(environ.get("REQUEST_METHOD", "GET")), target, pairs, environ.get("REMOTE_ADDR") or None
    )
    environ[_INCOMING_KEY] = incoming
    return incoming


def client_of_environ(environ: Environ) -> Client | None:
    client = environ.get(_CLIENT_KEY)
    return client if isinstance(client, Client) else None


class _Closing:
    """The app's body, passed through; on close, the request is reported."""

    def __init__(self, body: Iterable[bytes], done: Callable[[], None]) -> None:
        self._body = body
        self._done = done

    def __iter__(self) -> Iterator[bytes]:
        return iter(self._body)

    def close(self) -> None:
        try:
            close = getattr(self._body, "close", None)
            if close is not None:
                close()
        finally:
            self._done()


class AgentCrediaWSGIMiddleware:
    """``app.wsgi_app = AgentCrediaWSGIMiddleware(app.wsgi_app, client=client)``, or wrap any WSGI app."""

    def __init__(self, app: WSGIApp, client: Client | None = None, **options: Any) -> None:
        self.app = app
        self.client = client if client is not None else Client(**options)

    def __call__(self, environ: Environ, start_response: StartResponse) -> Iterable[bytes]:
        tag_paths = self.client.tag_paths
        path = environ.get("SCRIPT_NAME", "") + environ.get("PATH_INFO", "")
        route = tag_paths.route(path) if tag_paths is not None else None
        if tag_paths is not None and route is not None:
            return serve_tag_path_wsgi(self.client, tag_paths, route, environ, start_response)
        environ[_CLIENT_KEY] = self.client
        state: dict[str, Any] = {"status": None, "reported": False}

        def watched(status: str, headers: Any, exc_info: Any = None) -> Any:
            try:
                state["status"] = int(status.split(" ", 1)[0])
            except (ValueError, AttributeError):
                state["status"] = None
            return start_response(status, headers, exc_info) if exc_info else start_response(status, headers)

        def report() -> None:
            if state["reported"]:
                return
            state["reported"] = True
            try:
                name = environ.get(ROUTE_KEY)
                name = name if isinstance(name, str) and name else None
                no_route = name is None and environ.get(NO_ROUTE_KEY) is True and state["status"] == 404
                self.client.capture(incoming_of_environ(environ), name, no_route=no_route)
            except Exception:
                pass

        try:
            body = self.app(environ, watched)
        except BaseException:
            report()
            raise
        return _Closing(body, report)


def serve_tag_path_wsgi(
    client: Client, tag_paths: TagForwarder, route: str, environ: Environ, start_response: StartResponse
) -> Iterable[bytes]:
    """The tag's same-origin path on a WSGI server (plan 05 E2; plan 07 G11)."""
    headers: dict[str, str] = {}
    for key, value in environ.items():
        if key.startswith("HTTP_") and isinstance(value, str):
            headers[key[5:].replace("_", "-").lower()] = value
    for key, name in (("CONTENT_TYPE", "content-type"), ("CONTENT_LENGTH", "content-length")):
        if environ.get(key):
            headers[name] = environ[key]
    if route == "file":
        # One of the tag's files (plan 38 C2): no body is read.
        asked = environ.get("SCRIPT_NAME", "") + environ.get("PATH_INFO", "")
        answer = tag_paths.serve_file(environ.get("REQUEST_METHOD", "GET"), asked)
        start_response(f"{answer.status} {_phrase(answer.status)}", list(answer.headers))
        return [answer.body]
    declared = headers.get("content-length", "")
    body: bytes | None
    if declared.isdigit() and int(declared) > MAX_BODY_BYTES:
        body = None
    else:
        try:
            stream = environ["wsgi.input"]
            body = stream.read(int(declared)) if declared.isdigit() else stream.read(MAX_BODY_BYTES + 1)
        except Exception:
            body = None
        if body is not None and len(body) > MAX_BODY_BYTES:
            body = None
    if body is None:
        answer = TagPathAnswer(413)
    else:
        network = client.network(incoming_of_environ(environ))
        answer = tag_paths.forward(route, environ.get("REQUEST_METHOD", "GET"), headers, body, network)
    start_response(f"{answer.status} {_phrase(answer.status)}", list(answer.headers))
    return [answer.body]


def _phrase(status: int) -> str:
    try:
        return HTTPStatus(status).phrase
    except ValueError:
        return "Status"
