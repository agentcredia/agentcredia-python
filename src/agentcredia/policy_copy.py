"""The policy copy the SDK keeps (plan 07 E1; D61, D185), polled on its own thread.

Asked for at start and every 30 seconds with its ETag; a refusal of the key
(401 or 403) stops the polling; a failed or broken read keeps the last good
copy. The stop switch rides on the collector's answers too (plan 07 D4).
While the copy says paused, it is asked for once in the paused interval (15
minutes, the client's pause recheck), not every 30 seconds (plan 32 A2, D393).
"""

from __future__ import annotations

import threading
import time
from typing import Any, Callable

from . import _constants as K
from .contract import copy_applies_no_policy, decide_policies, read_policy_copy
from .http import Transport


def _settings_of(held: dict[str, Any], route: str) -> dict[str, Any] | None:
    own = None
    if held["source"]:
        own = next((r for r in held["routes"] if r["route"] == route and r["source"] == held["source"]), None)
    return own or next((r for r in held["routes"] if r["route"] == route and r["source"] is None), None)


def route_at(held: dict[str, Any], route: dict[str, Any]) -> dict[str, Any]:
    """The route as a policy reads it: its kind, method, source and whether it is sensitive."""
    method = route.get("method")
    upper = method.upper() if isinstance(method, str) else None
    settings = _settings_of(held, route["route"])
    return {
        "route": route["route"],
        "routeKind": route["routeKind"],
        "method": upper if upper in K.POLICY["httpMethods"] else None,
        "source": held["source"],
        "sensitive": settings["sensitive"] if settings else False,
    }


class PolicyCopyKeeper:
    def __init__(
        self,
        url: str,
        secret_key: str,
        transport: Transport,
        interval_s: float | None = None,
        paused_interval_s: float = 15 * 60,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._url = url
        self._headers = {"accept": "application/json", "authorization": f"{K.KEYS['authScheme']} {secret_key}"}
        self._transport = transport
        self._interval = interval_s if interval_s is not None else K.POLICY_COPY["pollSeconds"]
        self._paused_interval = paused_interval_s
        self._clock = clock
        self._asked_at: float | None = None
        self._copy: dict[str, Any] | None = None
        self._collector_says_off = False
        self._stopped = threading.Event()
        self._thread: threading.Thread | None = None
        self.refused_status: int | None = None

    def __repr__(self) -> str:
        return "PolicyCopyKeeper()"

    def current(self) -> dict[str, Any] | None:
        return self._copy

    def stopped_by_collector(self, off: bool) -> None:
        self._collector_says_off = off

    def _applies_none(self, held: dict[str, Any]) -> bool:
        return self._collector_says_off or copy_applies_no_policy(held)

    def mode(self) -> str:
        held = self._copy
        if held is None:
            return "observe"
        return "apply_none" if self._applies_none(held) else "apply"

    def enforcement(self, route: str) -> dict[str, Any]:
        try:
            held = self._copy
            if held is None:
                return {"enforce": False, "why": "observe"}
            if self._applies_none(held):
                return {"enforce": False, "why": "apply_none"}
            settings = _settings_of(held, route)
            if settings and settings["enforce"]:
                return {"enforce": True, "settings": settings}
            return {"enforce": False, "why": "not_enforced"}
        except Exception:
            return {"enforce": False, "why": "observe"}

    def decide(
        self, route: dict[str, Any], result: dict[str, Any], borrowed: dict[str, Any] | None = None
    ) -> dict[str, Any] | None:
        """The decision over the copy; a policy that reads a borrowed class reads ``borrowed`` (D317)."""
        try:
            held = self._copy
            if held is None or self._applies_none(held):
                return None
            return decide_policies(held["policies"], result, route_at(held, route), borrowed)
        except Exception:
            return None

    def refresh(self) -> None:
        if self._stopped.is_set():
            return
        headers = dict(self._headers)
        if self._copy is not None:
            headers["if-none-match"] = f'"{self._copy["version"]}"'
        try:
            res = self._transport("GET", self._url, headers, None, K.POLICY_COPY["timeoutMs"] / 1000)
        except Exception:
            return  # keep the last good copy
        if res.status == 304:
            return
        if res.status in (401, 403):
            self.refused_status = res.status
            self._stopped.set()
            return
        if not res.ok:
            return
        read = read_policy_copy(res.json())
        if read is not None:
            self._copy = read

    def tick_due(self) -> bool:
        """Whether a timer tick asks: always, but while the copy says paused, once the paused interval has passed.

        Half a tick of slack absorbs timer drift.
        """
        held = self._copy
        if held is not None and held.get("status") == "paused" and self._asked_at is not None:
            return self._clock() - self._asked_at + self._interval / 2 >= self._paused_interval
        return True

    def tick(self) -> None:
        if self.tick_due():
            self._asked_at = self._clock()
            self.refresh()

    def refresh_soon(self) -> None:
        """Ask now on a thread of its own, so the caller does not wait (the pause is over, plan 32 A2)."""
        if self._stopped.is_set():
            return
        threading.Thread(target=self.refresh, name="agentcredia-policy-copy-now", daemon=True).start()

    def start(self) -> None:
        if self._thread is not None or self._stopped.is_set():
            return

        def run() -> None:
            self._asked_at = self._clock()
            self.refresh()
            while not self._stopped.wait(self._interval):
                self.tick()

        self._thread = threading.Thread(target=run, name="agentcredia-policy-copy", daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._stopped.set()
