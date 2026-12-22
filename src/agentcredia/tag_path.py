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

Since plan 38 C2 (D417) it also serves the tag's own files under the same base
path, so a page can load the script from its own site:

    GET /_ac/tag/<version>/actor.js   and the two files beside it

Each is the published file, byte for byte, so its integrity value holds:
fetched once from our own address (never from anything the request names),
only for a version and a file name of the contract's shape
(``read_tag_file_path``), and held in memory, since a version's files never
change. A path that is not of that shape fetches nothing and is a 404; a miss
or a failed fetch is never held. And each passed-on send names this forwarder
(``AgentCredia-Forwarder: sdk-python/<version>``).
"""

from __future__ import annotations

import base64
import json
import re
import threading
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
# How many of the tag's files are fetched from our address at once; more are told 503.
FILE_FETCHES_AT_ONCE = 4
_SCRIPT_TYPE = re.compile(r"(?:text|application)/javascript\b", re.IGNORECASE)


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


_FILES = _T["files"]
_VERSION = re.compile(_FILES["versionPattern"], re.ASCII)


def read_tag_file_path(path: Any) -> tuple[str, str] | None:
    """The tag's file a path under the base names, as (version, file), read strictly (plan 38 S1).

    Exactly ``/tag/<version>/<file>``: a version of the contract's shape and one of
    the tag's file names. None for anything else, and nothing is then fetched.
    """
    if not isinstance(path, str) or len(path) > 64:
        return None
    parts = path.split("/")
    if len(parts) != 4 or parts[0] != "" or "/" + parts[1] != _FILES["folder"]:
        return None
    version, name = parts[2], parts[3]
    if not _VERSION.fullmatch(version) or name not in _FILES["names"]:
        return None
    return version, name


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


def _no_file(status: int, more: list[tuple[str, str]] | None = None) -> TagPathAnswer:
    """An answer of the files' route that is no file: never cached by anything in front."""
    return TagPathAnswer(status, [("cache-control", "no-store"), *(more or [])])


class _Fetch:
    """One fetch of a file, which every request for that file waits on."""

    def __init__(self) -> None:
        self.done = threading.Event()
        self.answer: TagPathAnswer | None = None


class TagForwarder:
    def __init__(
        self,
        base_path: str,
        secret_key: str,
        events_url: str,
        result_url: str,
        transport: Transport,
        timeout_s: float = TIMEOUT_S,
        *,
        version: str = "0",
        tag_files_origin: str | None = None,
    ) -> None:
        base = check_tag_path(base_path)
        self._base = base
        self._paths = {f"{base}{path}": name for name, path in _ROUTES}
        self._files_under = f"{base}{_FILES['folder']}/"
        self._files_origin = tag_files_origin or _FILES["origin"]
        self._auth = f"{K.KEYS['authScheme']} {secret_key}"
        self._urls = {"events": events_url, "result": result_url}
        self._transport = transport
        self._timeout = timeout_s
        # Which forwarder passed a send on (plan 38 B1): for Integrations only.
        self._forwarder = f"{_T['forwarderName']}/{version}"
        # The files held, by version in the order first held, then by name; and the fetches going.
        self._lock = threading.Lock()
        self._held: dict[str, dict[str, tuple[bytes, str]]] = {}
        self._fetching: dict[str, _Fetch] = {}

    def __repr__(self) -> str:  # never the key
        return "TagForwarder()"

    def route(self, path: str | None) -> str | None:
        """Which of the tag's paths a request path is (its query ignored), or None."""
        if not isinstance(path, str):
            return None
        bare = re.split(r"[?#]", path, maxsplit=1)[0]
        named = self._paths.get(bare)
        # Everything under the files' folder is ours to answer, a file or a 404.
        return named or ("file" if bare.startswith(self._files_under) else None)

    def _file_answer(self, have: tuple[bytes, str], head: bool) -> TagPathAnswer:
        body, content_type = have
        return TagPathAnswer(
            200,
            [
                ("content-type", content_type),
                ("cache-control", _FILES["cacheControl"]),
                ("x-content-type-options", "nosniff"),
                ("content-length", str(len(body))),
            ],
            b"" if head else body,
        )

    def _fetch_file(self, version: str, name: str) -> TagPathAnswer:
        """One file from our own address. Held only when it is a file; never raises."""
        url = f"{self._files_origin}{_FILES['folder']}/{version}/{name}"
        try:
            res = self._transport("GET", url, {}, None, self._timeout)
        except Exception:
            return _no_file(502)
        if res.status in (403, 404):
            # Not a published file: our address answers either for a key it does not hold.
            return _no_file(404)
        if res.status != 200 or not res.body or len(res.body) > _FILES["maxBytes"]:
            return _no_file(502)
        sent = res.header("content-type") or ""
        have = (bytes(res.body), sent if _SCRIPT_TYPE.match(sent) else _FILES["contentType"])
        with self._lock:
            if version not in self._held and len(self._held) >= _FILES["versionsHeld"]:
                del self._held[next(iter(self._held))]
            self._held.setdefault(version, {})[name] = have
        return self._file_answer(have, False)

    def serve_file(self, method: str, path: str | None) -> TagPathAnswer:
        """One of the tag's files under the base path (plan 38 C2). Never raises."""
        verb = method.upper()
        if verb not in ("GET", "HEAD"):
            return _no_file(405, [("allow", "GET, HEAD")])
        bare = re.split(r"[?#]", path or "", maxsplit=1)[0]
        ref = read_tag_file_path(bare[len(self._base) :]) if bare.startswith(self._base + "/") else None
        if ref is None:
            return _no_file(404)
        version, name = ref
        head = verb == "HEAD"
        key = f"{version}/{name}"
        mine = False
        with self._lock:
            have = self._held.get(version, {}).get(name)
            going = None if have is not None else self._fetching.get(key)
            if have is None and going is None:
                if len(self._fetching) >= FILE_FETCHES_AT_ONCE:
                    return _no_file(503, [("retry-after", "1")])
                going = self._fetching[key] = _Fetch()
                mine = True
        if have is not None:
            return self._file_answer(have, head)
        assert going is not None
        if mine:
            try:
                going.answer = self._fetch_file(version, name)
            finally:
                with self._lock:
                    self._fetching.pop(key, None)
                going.done.set()
        else:
            going.done.wait(self._timeout + 1.0)
        answer = going.answer or _no_file(502)
        return TagPathAnswer(answer.status, answer.headers, b"") if head else answer

    def forward(
        self,
        route: str,
        method: str,
        headers: Mapping[str, str],
        body: bytes,
        network: Mapping[str, Any],
        path: str | None = None,
    ) -> TagPathAnswer:
        """Passes one request on, or serves one of the tag's files (``path`` names it).

        ``headers`` by lower-case name. Never raises.
        """
        if route == "file":
            return self.serve_file(method, path)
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
            _T["forwarderHeader"]: self._forwarder,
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
