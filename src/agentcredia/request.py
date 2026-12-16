"""What the SDK reads from a request (plan 04 G2; D10, D116, D137), as the Node SDK does.

A request here is an ``Incoming``: its method, its target as received, its
headers by lower-case name, and the connection's peer address. Each framework
adapter builds one. A request is sent when its path is one of ``routes`` or it
is a page request (on by default); a decision reads any route.

A speculative fetch (a framework's or a browser's prefetch of a page a
visitor may open next) is reported by its mark's name, never its header
(D219): the SDK decides nothing, and whether the request is counted is
decided on our side, by its session.

Whether each of the headers a browser sends on a page load arrived is sent,
never their values, with ``Accept-Language``'s first language tag (D378);
where the customer says its pages carry the browser tag (``tag_on_pages``), a
page request's event is marked as served it (D379).

A test link's ID (D230) is the one thing read from the query string: the
parameter ``ac_link``, and only a value of the ID's exact shape. It lets the
customer find the traffic that came through a link they made; it is no
evidence, and nothing else of the query is read or sent.

Only the headers a check needs are sent, exactly as received, and never a
header that may carry a credential (D137), whatever names or covers it. The
forwarding headers and the peer address go as raw facts: the trust decision
is made on our side (D10).
"""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Sequence

from . import _constants as K
from .config import AgentCrediaConfigError
from .contract import base64url_encode, js_length, route_path

_N = K.NETWORK
_STATIC_FILE = re.compile(r"\.(?!html?$|md$|txt$)[a-z0-9]{1,8}$", re.IGNORECASE | re.ASCII)
_PAGE_ACCEPT = re.compile(r"text/html|application/xhtml\+xml|text/(?:x-)?markdown|\*/\*", re.IGNORECASE)
_HEADER_NAME = re.compile(r"[a-z0-9-]{1,64}", re.IGNORECASE | re.ASCII)
_ABSOLUTE = re.compile(r"[a-z][a-z0-9+.-]*://[^/?#]*", re.IGNORECASE | re.ASCII)
_COVERED_LIST = re.compile(r"\(([^)]*)\)")
_QUOTED = re.compile(r'"([^"]*)"')
MAX_FORWARDED_VALUE = 1024
MAX_STRING = K.LIMITS["maxFactStringLength"]


def speculative_mark_of(method: str, header: Callable[[str], str | None]) -> str | None:
    """The mark a request carries, by the contract's rules (D219), or None."""
    spec = K.SPECULATIVE
    if method.upper() != spec["method"]:
        return None
    for mark in spec["marks"]:
        value = header(spec["headers"][mark])
        if not isinstance(value, str) or value.strip() == "":
            continue
        if mark != "sec_purpose_prefetch":
            return str(mark)
        if value.split(";")[0].strip().lower() == spec["secPurposePrefetch"]:
            return str(mark)
    return None


def named_headers_of(header: Callable[[str], str | None]) -> dict[str, Any] | None:
    """What is sent of a request's named headers (D265), or None.

    Only the headers the contract names: the value of one matched by its
    value, and only the name of one matched by presence.
    """
    spec = K.NAMED_HEADERS
    values: dict[str, str] = {}
    present: list[str] = []
    for named in spec["headers"]:
        value = header(named["name"])
        if not isinstance(value, str):
            continue
        if named["sends"] == "presence":
            present.append(named["name"])
        elif js_length(value) <= spec["valueMax"]:
            values[named["name"]] = value
    if not values and not present:
        return None
    sent: dict[str, Any] = {}
    if values:
        sent["values"] = values
    if present:
        sent["present"] = present
    return sent


_LANGUAGE_TAG = re.compile(r"[A-Za-z]{1,8}(?:-[A-Za-z0-9]{1,8})*", re.ASCII)


def first_language_tag(value: str | None) -> str | None:
    """``Accept-Language``'s first language tag as sent (``en-US``), or None (D378)."""
    if not isinstance(value, str):
        return None
    first = value.split(",")[0].split(";")[0].strip()
    if len(first) > K.BROWSER_HEADERS["languageMaxLength"] or not _LANGUAGE_TAG.fullmatch(first):
        return None
    return first


def browser_headers_of(header: Callable[[str], str | None], secure: bool | None = None) -> dict[str, Any]:
    """The presence of the navigation headers and the browser language, as the contract sends them."""
    present = [name for name in K.BROWSER_HEADERS["headers"] if isinstance(header(name), str)]
    out: dict[str, Any] = {"present": present}
    language = first_language_tag(header("accept-language"))
    if language is not None:
        out["language"] = language
    if secure is not None:
        out["secure"] = secure
    return out


_TEST_LINK_ID = re.compile(K.TEST_LINK["idPattern"], re.ASCII)


def link_id_of(target: str | None) -> str | None:
    """The test link ID of a request target or a URL, by the contract's rules (D230), or None."""
    if not isinstance(target, str):
        return None
    # A fragment is no part of the query, wherever a ``?`` stands in it.
    before = target.split("#", 1)[0]
    at = before.find("?")
    if at < 0:
        return None
    query = before[at + 1 :]
    prefix = K.TEST_LINK["param"] + "="
    for pair in query.split("&"):
        if pair.startswith(prefix):
            value = pair[len(prefix) :]
            return value if _TEST_LINK_ID.fullmatch(value) else None
    return None


@dataclass
class Incoming:
    """One request as the SDK reads it. ``headers`` maps lower-case names to every value received."""

    method: str
    target: str
    headers: dict[str, list[str]] = field(default_factory=dict)
    peer: str | None = None
    # Set once ``/v1/decision`` answered for it: its evidence was filed there (D133).
    decided: bool = False
    # The customer's own identifiers for it (``Client.identify``), and its declaration (``declare``).
    identified: dict[str, str] = field(default_factory=dict)
    declared: dict[str, str] | None = None

    def header(self, name: str) -> str | None:
        values = self.headers.get(name.lower())
        return None if not values else ", ".join(values)

    @staticmethod
    def from_pairs(
        method: str, target: str, pairs: Iterable[tuple[str, str]], peer: str | None = None
    ) -> "Incoming":
        headers: dict[str, list[str]] = {}
        for name, value in pairs:
            headers.setdefault(name.lower(), []).append(value)
        return Incoming(method=method, target=target, headers=headers, peer=peer)


def is_credential_header(name: str) -> bool:
    return K.CREDENTIAL_HEADER.test(name)


def covered_header_names(signature_input: str) -> list[str]:
    """The header names a ``Signature-Input`` covers (never a derived ``@`` component)."""
    names: list[str] = []
    for inner in _COVERED_LIST.findall(signature_input):
        for name in _QUOTED.findall(inner):
            low = name.lower()
            if name and not name.startswith("@") and low not in names:
                names.append(low)
    return names


def route_chosen(path: str, routes: Sequence[Any]) -> bool:
    for r in routes:
        if isinstance(r, str):
            if (r.endswith("*") and path.startswith(r[:-1])) or path == r:
                return True
        elif r.search(path):
            return True
    return False


def is_page_request(method: str, accept: str | None, path: str) -> bool:
    return (
        method in ("GET", "HEAD")
        and (accept is None or accept == "" or _PAGE_ACCEPT.search(accept) is not None)
        and _STATIC_FILE.search(path) is None
    )


def path_of(target: str | None) -> str | None:
    if not target:
        return None
    m = _ABSOLUTE.match(target)
    rest = (target[m.end() :] or "/") if m else target
    return route_path(rest)


def caller_code_of(secret: str, credential: str) -> str:
    """A caller's API key as a one-way code (D137): the key itself is never sent."""
    digest = hmac.new(secret.encode("utf-8"), credential.encode("utf-8"), hashlib.sha256).digest()
    return base64url_encode(digest)


class RequestReader:
    def __init__(
        self,
        *,
        routes: Sequence[Any] = (),
        page_requests: bool = True,
        proxy: dict[str, Any] | None = None,
        host_header: str | None = None,
        caller_code: tuple[str, Callable[[Incoming], str | None]] | None = None,
        tag_on_pages: bool = False,
    ) -> None:
        for r in routes:
            if isinstance(r, str):
                if not r.startswith("/"):
                    raise AgentCrediaConfigError("a route must start with /")
            elif not isinstance(r, re.Pattern):
                raise AgentCrediaConfigError("routes must be paths, prefixes ending in *, or compiled patterns")
        if proxy is not None and not (
            proxy == {"kind": "direct"}
            or (
                proxy.get("kind") == "proxies"
                and isinstance(proxy.get("header"), str)
                and _HEADER_NAME.fullmatch(proxy["header"])
                and not is_credential_header(proxy["header"])
                and isinstance(proxy.get("trustedHops"), int)
                and not isinstance(proxy.get("trustedHops"), bool)
                and 1 <= proxy["trustedHops"] <= 10
            )
        ):
            raise AgentCrediaConfigError(
                'proxy is {"kind": "direct"} or {"kind": "proxies", "header": ..., "trustedHops": 1 to 10}'
            )
        host = host_header.lower() if host_header is not None else None
        if host is not None and (not _HEADER_NAME.fullmatch(host) or is_credential_header(host)):
            raise AgentCrediaConfigError("host_header is not a header name")
        if caller_code is not None:
            secret, read = caller_code
            if not isinstance(secret, str) or len(secret) < 32:
                raise AgentCrediaConfigError("caller_code's secret must be at least 32 characters")
            if not callable(read):
                raise AgentCrediaConfigError("caller_code's reader must be a function")
        self._routes = list(routes)
        self._pages = page_requests
        self._proxy = proxy
        self._host = host
        self._caller = caller_code
        self._tag_on_pages = tag_on_pages is True
        names = list(_N["forwardingHeaders"])
        if proxy and proxy.get("kind") == "proxies" and proxy["header"].lower() not in names:
            names.append(proxy["header"].lower())
        self._forwarding = names

    def network(self, request: Incoming, max_value: int = MAX_FORWARDED_VALUE) -> dict[str, Any]:
        forwarded: dict[str, str] = {}
        for name in self._forwarding:
            value = request.header(name)
            if value is not None and js_length(value) <= max_value:
                forwarded[name] = value
        out: dict[str, Any] = {}
        if request.peer:
            out["peerAddress"] = request.peer
        out["forwarded"] = forwarded
        out["platform"] = _N["platform"]
        if self._proxy:
            out["proxy"] = self._proxy
        return out

    def read(self, request: Incoming, always: bool = False) -> dict[str, Any] | None:
        """``{kind, route, facts}`` for a request the SDK sends, or None."""
        method = (request.method or "GET").upper()
        path = path_of(request.target)
        if path is None:
            return None
        if (
            not always
            and not route_chosen(path, self._routes)
            and not (self._pages and is_page_request(method, request.header("accept"), path))
        ):
            return None
        wanted = list(_N["checkHeaders"])
        prefix = _N["generatedSdkHeaderPrefix"]
        for name in request.headers:
            if name.startswith(prefix) and name not in wanted:
                wanted.append(name)
        signature_input = request.header("signature-input")
        if signature_input:
            for name in covered_header_names(signature_input):
                if name not in wanted:
                    wanted.append(name)
        headers: dict[str, str] = {}
        for name in wanted:
            value = request.header(name)
            if value is not None and not is_credential_header(name) and js_length(value) <= MAX_STRING:
                headers[name] = value
        facts: dict[str, Any] = {
            _N["requestHeadersKey"]: headers,
            _N["networkFactsKey"]: self.network(request, MAX_STRING),
        }
        host = request.header(self._host or "host")
        if host and js_length(host) <= MAX_STRING:
            facts[_N["requestFactsKey"]] = {"method": method, "host": host.split(",")[0].strip()}
        named = named_headers_of(request.header)
        if named is not None:
            facts[K.NAMED_HEADERS["factsKey"]] = named
        mark = speculative_mark_of(method, request.header)
        if mark is not None:
            facts[K.SPECULATIVE["factsKey"]] = {"mark": mark}
        # The navigation headers' presence and the browser language (D378). Whether the request was
        # secure is not known to this SDK: nothing a client sends can say it.
        facts[K.BROWSER_HEADERS["factsKey"]] = browser_headers_of(request.header)
        accept = request.header("accept") or ""
        if (
            self._tag_on_pages
            and method == "GET"
            and is_page_request(method, request.header("accept"), path)
            and "markdown" not in accept.lower()
        ):
            facts[K.BROWSER_HEADERS["tagServedKey"]] = True
        link = link_id_of(request.target)
        if link is not None:
            facts[K.TEST_LINK["factsKey"]] = {"id": link}
        if self._caller is not None:
            secret, read = self._caller
            try:
                credential = read(request)
            except Exception:  # the customer's reader never breaks the request
                credential = None
            if isinstance(credential, str) and credential != "":
                facts[_N["callerFactsKey"]] = {"apiKeyCode": caller_code_of(secret, credential)}
        return {"kind": "request", "route": path, "facts": facts}
