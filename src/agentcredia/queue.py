"""The queue, its batches, retries and breaker (plan 04 G1; D59, S9), as the Node SDK has them.

Events wait in a bounded queue and go out in batches by count and by bytes.
A send that fails is retried with backoff and jitter, honouring
``Retry-After``; after several failures in a row a breaker stops sending for a
while. Nothing here ever raises into the customer's request.
"""

from __future__ import annotations

import random as _random
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable

from . import _constants as K
from .http import Response, Transport


def utf8_bytes(s: str) -> int:
    return len(s.encode("utf-8"))


@dataclass
class Batch:
    events: list[str]
    attempts: list[int]
    bytes: int


class EventQueue:
    """Events as JSON text, oldest first, bounded by count; each batch fits the envelope's bytes."""

    def __init__(self, max_queued: int, max_events: int, max_batch_bytes: int, envelope_bytes: int) -> None:
        self._items: deque[tuple[str, int, int]] = deque()  # json, bytes, attempts
        self._bytes = 0
        self.max_queued = max_queued
        self.max_events = max_events
        self.room_per_batch = max_batch_bytes - envelope_bytes

    def __len__(self) -> int:
        return len(self._items)

    def push(self, json_text: str) -> str:
        size = utf8_bytes(json_text)
        if size > self.room_per_batch:
            return "too_large"
        if len(self._items) >= self.max_queued:
            return "queue_full"
        self._items.append((json_text, size, 0))
        self._bytes += size
        return "queued"

    def requeue(self, events: list[tuple[str, int]]) -> None:
        for json_text, attempts in reversed(events):
            size = utf8_bytes(json_text)
            self._items.appendleft((json_text, size, attempts))
            self._bytes += size

    def has_full_batch(self) -> bool:
        return (
            len(self._items) >= self.max_events
            or self._bytes + max(0, len(self._items) - 1) > self.room_per_batch
        )

    def take(self) -> Batch | None:
        if not self._items:
            return None
        events: list[str] = []
        attempts: list[int] = []
        size = 0
        while len(events) < self.max_events and self._items:
            json_text, n, tries = self._items[0]
            added = n + (1 if events else 0)
            if events and size + added > self.room_per_batch:
                break
            self._items.popleft()
            self._bytes -= n
            events.append(json_text)
            attempts.append(tries)
            size += added
        return Batch(events, attempts, size)

    def clear(self) -> int:
        n = len(self._items)
        self._items.clear()
        self._bytes = 0
        return n


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 4
    base_delay_ms: int = 1_000
    max_delay_ms: int = 30_000


def retry_delay_ms(
    policy: RetryPolicy, attempt: int, retry_after_s: float | None, random: Callable[[], float]
) -> float:
    backoff = min(policy.max_delay_ms, policy.base_delay_ms * 2 ** (attempt - 1))
    jittered = backoff + int(random() * backoff * 0.5)
    floor = 0 if retry_after_s is None else retry_after_s * 1000
    return max(floor, jittered) + (int(random() * 1000) if floor > 0 else 0)


def retry_after_seconds(value: str | None, now_ms: float) -> float | None:
    """``Retry-After`` as seconds: a number of seconds, or an HTTP date."""
    if value is None or value.strip() == "":
        return None
    text = value.strip()
    if text.isascii() and text.isdigit():
        return float(int(text))
    try:
        at = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    return max(0.0, -(-(at.timestamp() * 1000 - now_ms) // 1000))


class CircuitBreaker:
    def __init__(self, failure_threshold: int, cool_down_ms: int, now: Callable[[], float]) -> None:
        self._failures = 0
        self._opened_at: float | None = None
        self._threshold = failure_threshold
        self._cool = cool_down_ms
        self._now = now

    def allows(self) -> bool:
        return self._opened_at is None or self._now() - self._opened_at >= self._cool

    @property
    def is_open(self) -> bool:
        return self._opened_at is not None

    def success(self) -> None:
        self._failures = 0
        self._opened_at = None

    def failure(self) -> None:
        self._failures += 1
        if self._opened_at is not None or self._failures >= self._threshold:
            self._opened_at = self._now()


class BatchSender:
    """Sends one envelope, retrying what may be retried. Returns what happened, never raises."""

    def __init__(
        self,
        url: str,
        secret_key: str,
        user_agent: str,
        timeout_s: float,
        retry: RetryPolicy,
        transport: Transport,
        sleep: Callable[[float], None],
        random: Callable[[], float],
        now: Callable[[], float],
    ) -> None:
        self._url = url
        self._headers = {
            "authorization": f"{K.KEYS['authScheme']} {secret_key}",
            "content-type": "application/json",
            "user-agent": user_agent,
        }
        self._timeout = timeout_s
        self._retry = retry
        self._transport = transport
        self._sleep = sleep
        self._random = random
        self._now = now

    def __repr__(self) -> str:  # never the key
        return f"BatchSender(url={self._url!r})"

    def send(self, body: bytes, event_count: int) -> dict[str, Any]:
        status: int | None = None
        for attempt in range(1, self._retry.max_attempts + 1):
            retry_after: float | None = None
            try:
                res: Response = self._transport("POST", self._url, self._headers, body, self._timeout)
                status = res.status
                if res.ok:
                    answer = res.json()
                    answer = answer if isinstance(answer, dict) else {}
                    rejected = [
                        {"index": r["index"], "code": r["code"]}
                        for r in (answer.get("rejected") or [])
                        if isinstance(r, dict)
                        and isinstance(r.get("index"), int)
                        and not isinstance(r.get("index"), bool)
                        and isinstance(r.get("code"), str)
                    ]
                    accepted = answer.get("accepted")
                    return {
                        "kind": "sent",
                        "accepted": accepted if isinstance(accepted, int) else event_count,
                        "rejected": rejected,
                        "enforcementOff": answer.get("enforcementOff") is True,
                        "countsKept": answer["countsKept"] if isinstance(answer.get("countsKept"), bool) else None,
                    }
                refusal = res.json()
                if isinstance(refusal, dict) and refusal.get("code") == "paused":
                    # The collector counted what the block says was held back (plan 32 B2).
                    held_kept = refusal.get(K.SENDER_COUNTS["heldKeptField"]) is True
                    return {"kind": "paused", "status": res.status, "heldKept": held_kept}
                if res.status in (401, 403):
                    return {"kind": "stop", "status": res.status}
                if res.status not in K.ENVELOPE["retryableStatuses"]:
                    kind = "failed" if res.status >= 500 else "refused"
                    return {"kind": kind, "status": res.status}
                retry_after = retry_after_seconds(res.header(K.ENVELOPE["retryAfterHeader"]), self._now())
            except Exception:  # no answer: the collector is down or slow
                status = None
            if attempt < self._retry.max_attempts:
                self._sleep(retry_delay_ms(self._retry, attempt, retry_after, self._random) / 1000)
        return {"kind": "failed", "status": status}


def now_ms() -> float:
    return time.time() * 1000


def iso_ms(ms: float) -> str:
    """``Date.prototype.toISOString``: UTC, to the millisecond, always 24 characters."""
    whole = int(ms // 1000)
    t = datetime.fromtimestamp(whole, tz=timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S") + f".{int(ms % 1000):03d}Z"


default_random = _random.random
