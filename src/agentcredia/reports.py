"""Whether the app applied a decision's action, and a step-up's outcome (plan 07 G8; D68, D135).

Returned, applied and unreported stay apart. Each report is queued and sent
on the SDK's own thread with its events, at most ``max`` a send, and on
``flush`` and ``close``, as the Node SDK sends them:

  - ``report`` never waits, never raises and never calls us in a request's
    way; a full queue drops the newest report (an unreported decision).
  - A send that gets no answer, or a status the contract names retryable,
    keeps its reports for the next; any other refusal drops them (they would
    never be kept).
  - Only a report the service reads is queued: one it refuses refuses its
    whole batch, so the client checks each before it gets here.
"""

from __future__ import annotations

import threading
from typing import Any

from . import _constants as K
from .contract import json_dumps
from .http import Transport
from .queue import utf8_bytes

_R = K.DECISION_REPORTS


class DecisionReporter:
    def __init__(self, url: str, secret_key: str, transport: Transport) -> None:
        self._url = url
        self._headers = {
            "authorization": f"{K.KEYS['authScheme']} {secret_key}",
            "content-type": "application/json",
        }
        self._transport = transport
        self._waiting: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._send_lock = threading.Lock()
        self.dropped = 0

    def __repr__(self) -> str:  # never the key
        return "DecisionReporter()"

    def report(self, decision_id: str, kind: str, challenge_outcome: str | None = None) -> bool:
        """Queues one report; True when a full batch now waits (the sender is woken)."""
        try:
            if kind == "challenge" and not challenge_outcome:
                return False  # a step-up's report names its outcome, or it is not one
            entry: dict[str, Any] = {"decisionId": decision_id, "kind": kind}
            if kind == "challenge":
                entry["challengeOutcome"] = challenge_outcome
            with self._lock:
                if len(self._waiting) >= _R["queueMax"]:
                    self.dropped += 1
                    return False
                self._waiting.append(entry)
                return len(self._waiting) >= _R["max"]
        except Exception:
            return False

    def waiting(self) -> int:
        return len(self._waiting)

    def _take(self) -> list[dict[str, Any]]:
        """The next batch: at most ``max`` reports and ``maxBytes`` of body."""
        with self._lock:
            batch: list[dict[str, Any]] = []
            size = utf8_bytes('{"reports":[]}')
            for entry in self._waiting[: _R["max"]]:
                more = utf8_bytes(json_dumps(entry)) + (1 if batch else 0)
                if batch and size + more > _R["maxBytes"]:
                    break
                batch.append(entry)
                size += more
            return batch

    def _send_once(self) -> bool:
        batch = self._take()
        if not batch:
            return False
        try:
            res = self._transport(
                "POST",
                self._url,
                self._headers,
                json_dumps({"reports": batch}).encode("utf-8"),
                _R["sendTimeoutMs"] / 1000,
            )
            if not res.ok and res.status in K.ENVELOPE["retryableStatuses"]:
                return False
        except Exception:
            return False
        # Kept, or refused for good: either way these are done.
        with self._lock:
            del self._waiting[: len(batch)]
            return len(self._waiting) > 0

    def flush(self) -> None:
        """Sends what is waiting, on the calling thread. Never raises."""
        if not self._send_lock.acquire(blocking=False):
            return
        try:
            while self._send_once():
                pass
        except Exception:
            return
        finally:
            self._send_lock.release()
