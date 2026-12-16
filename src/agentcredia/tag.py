"""The browser tag's cookies, read on the server (plan 05 G1; D62).

``ac_session`` names the visit; ``ac_token`` carries the result our decision
service signed for it. A token is verified offline against our published
keys (``/v1/token-keys``, read once and then every five minutes, on its own
thread) with ``cryptography``'s Ed25519 (D189), and held only when it is this
visit's. What the token says goes to us as its outcome only.
"""

from __future__ import annotations

import hashlib
import threading
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import _constants as K
from .contract import (
    base64url_decode,
    read_session_cookie,
    read_token_key_set,
    source_key_code,
    verify_result_token,
)
from .http import Transport

TOKEN_KEYS_REFRESH_S = 300.0
TOKEN_KEYS_TIMEOUT_S = 5.0


def cookie_values(header: str | None, name: str) -> list[str]:
    if not header:
        return []
    out = []
    for part in header.split(";"):
        eq = part.find("=")
        if eq > 0 and part[:eq].strip() == name:
            out.append(part[eq + 1 :].strip())
    return out


class TokenVerifier:
    def __init__(self, source_key: str, keys: dict[str, Any], now: Callable[[], float]) -> None:
        self._source = source_key_code(hashlib.sha256(source_key.encode("utf-8")).digest())
        self._now = now
        self._keys: dict[str, Ed25519PublicKey] = {}
        self.set_keys(keys)

    def set_keys(self, key_set: dict[str, Any]) -> None:
        self._keys = {
            k["kid"]: Ed25519PublicKey.from_public_bytes(base64url_decode(k["x"]) or b"")
            for k in key_set["keys"]
        }

    def _check(self, kid: str, signing_input: str, signature: bytes) -> str:
        key = self._keys.get(kid)
        if key is None:
            return "unknown_key"
        try:
            key.verify(signature, signing_input.encode("ascii"))
            return "valid"
        except InvalidSignature:
            return "invalid"

    def verify(self, token: str, now_ms: float) -> dict[str, Any]:
        return verify_result_token(
            token,
            check_signature=self._check,  # type: ignore[arg-type]
            source=self._source,
            now_ms=now_ms,
        )


class TagCookieReader:
    def __init__(
        self, source_key: str, token_keys_url: str, transport: Transport, now: Callable[[], float]
    ) -> None:
        self._source_key = source_key
        self._url = token_keys_url
        self._transport = transport
        self._now = now
        self._verifier: TokenVerifier | None = None
        self._started = False
        self._stop = threading.Event()
        self._lock = threading.Lock()

    def refresh(self) -> None:
        try:
            res = self._transport("GET", self._url, {"accept": "application/json"}, None, TOKEN_KEYS_TIMEOUT_S)
            if not res.ok:
                return
            key_set = read_token_key_set(res.json())
            if key_set is None:
                return
            if self._verifier is None:
                self._verifier = TokenVerifier(self._source_key, key_set, self._now)
            else:
                self._verifier.set_keys(key_set)
        except Exception:  # keep the last set; the next read may succeed
            return

    def _start(self) -> None:
        with self._lock:
            if self._started or self._stop.is_set():
                return
            self._started = True

        def run() -> None:
            self.refresh()
            while not self._stop.wait(TOKEN_KEYS_REFRESH_S):
                self.refresh()

        threading.Thread(target=run, name="agentcredia-token-keys", daemon=True).start()

    def read(self, cookie_header: str | None) -> dict[str, Any]:
        """``{sessionId?, facts?, result?}``; never raises."""
        try:
            now = self._now()
            session = next(
                (s for s in (read_session_cookie(v, now) for v in cookie_values(cookie_header, K.SESSION["cookie"])) if s),
                None,
            )
            tokens = cookie_values(cookie_header, K.SESSION["tokenCookie"])
            if session is None and not tokens:
                return {}
            token: dict[str, Any] = {"outcome": "absent"}
            result = None
            if tokens:
                self._start()
                verifier = self._verifier
                if verifier is None:
                    token = {"outcome": "no_keys"}
                else:
                    results = [verifier.verify(t, now) for t in tokens]
                    ok = next((r for r in results if r["ok"]), None)
                    if ok is not None:
                        token = {"outcome": "valid"}
                        if session is not None:
                            token["sameSession"] = ok["claims"].get("session") == session["sessionId"]
                        if session is None or ok["claims"].get("session") == session["sessionId"]:
                            result = ok["claims"]["result"]
                    else:
                        first = results[0]
                        token = {"outcome": "valid" if first["ok"] else first["problem"]}
            out: dict[str, Any] = {}
            if session is not None:
                out["sessionId"] = session["sessionId"]
            out["facts"] = {K.TOKEN["factsKey"]: token}
            if result is not None:
                out["result"] = result
            return out
        except Exception:
            return {}

    def close(self) -> None:
        self._stop.set()
