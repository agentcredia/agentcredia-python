"""Where the SDK keeps held results, marks and rate-limit counters (plan 07 E6, G9; D62, D67, D125, D136, S7).

One interface, three adapters, as the Node SDK has them:

  - ``MemoryStore``: in the process. The default on a long-running server: a
    bounded map with each entry's own expiry, the oldest put out first.
  - ``redis_store(send)``: the customer's own Redis, through the client it
    already has, given as a function that sends one command (no dependency
    here): ``lambda args: r.execute_command(*args)`` for redis-py.
  - ``async_redis_store(send)``: the same for an asyncio client, the
    function a coroutine: ``lambda args: r.execute_command(*args)`` for
    ``redis.asyncio``. The SDK's store calls run off the event loop (in
    ``adecide`` and the other ``a``-calls) and are sent on the app's loop.

The keys and values are the Node SDK's (``ac:r:``, ``ac:c:``, ``ac:m:``; a
held result is ``{"result", "until"}``), so a Node app and a Python app
sharing one Redis read each other's. A held result stays in the customer's
store, never ours (D136). Counters are approximate (D67): a fixed window
per key. Nothing here raises to its caller: ``GuardedStore`` gives every
adapter the contract's time limit, and a store that cannot be reached
behaves as if nothing is held and every counter is under its limit, so the
request is allowed (D64, D67, S7).
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import math
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Protocol

from . import _constants as K

RESULT_PREFIX = "ac:r:"
COUNTER_PREFIX = "ac:c:"
MARK_PREFIX = "ac:m:"

STORE_TIMEOUT_MS = K.DECISION["storeTimeoutMs"]


@dataclass(frozen=True)
class Hit:
    count: int
    """The count in the current window, this hit included."""
    reset_at: float
    """When the window ends (unix seconds)."""


class Store(Protocol):
    def get_result(self, key: str) -> dict[str, Any] | None: ...
    def put_result(self, key: str, entry: dict[str, Any], ttl_seconds: float) -> None: ...
    def hit(self, key: str, window_seconds: float) -> Hit: ...
    def mark(self, key: str, ttl_seconds: float) -> None: ...
    def marked(self, key: str) -> bool: ...


def _window_of(now_s: float, window_s: float) -> float:
    return math.floor(now_s / window_s) * window_s


def _counter_key(key: str, start: float) -> str:
    # The window's start as JavaScript writes a whole number, so both SDKs count in one key.
    return f"{COUNTER_PREFIX}{key}:{int(start) if start == int(start) else start}"


def _text(value: Any) -> str | None:
    """redis-py answers bytes unless decode_responses is set; None when absent."""
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def _read_entry(text: str | None, now_s: float) -> dict[str, Any] | None:
    if not isinstance(text, str):
        return None
    try:
        e = json.loads(text)
    except ValueError:
        return None
    if (
        isinstance(e, dict)
        and isinstance(e.get("until"), (int, float))
        and not isinstance(e.get("until"), bool)
        and e["until"] > now_s
        and isinstance(e.get("result"), dict)
    ):
        return e
    return None


def _mark_holds(text: str | None, now_s: float) -> bool:
    """A mark holds its own end, so it ends on time whatever the store keeps."""
    if text is None:
        return False
    try:
        return float(text) > now_s
    except ValueError:
        return False


def _js_number(n: float) -> str:
    """A number as JavaScript's ``String`` writes it, for values both SDKs read."""
    return str(int(n)) if n == int(n) else repr(n)


def _ex(ttl_seconds: float) -> str:
    return str(max(1, math.ceil(ttl_seconds)))


class MemoryStore:
    """In the process: the default on a long-running server. At most ``max_entries`` held at once."""

    def __init__(self, now: Callable[[], float], max_entries: int = K.DECISION["memoryStoreMaxEntries"]) -> None:
        self._now_ms = now
        self._max = max_entries
        self._entries: OrderedDict[str, tuple[float, str]] = OrderedDict()
        self._lock = threading.Lock()

    def _now(self) -> float:
        return self._now_ms() / 1000

    def _get(self, key: str) -> str | None:
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            until, value = entry
            if self._now() >= until:
                del self._entries[key]
                return None
            return value

    def _put(self, key: str, value: str, ttl_seconds: float) -> None:
        with self._lock:
            self._entries.pop(key, None)
            self._entries[key] = (self._now() + ttl_seconds, value)
            while len(self._entries) > self._max:
                self._entries.popitem(last=False)

    def get_result(self, key: str) -> dict[str, Any] | None:
        return _read_entry(self._get(RESULT_PREFIX + key), self._now())

    def put_result(self, key: str, entry: dict[str, Any], ttl_seconds: float) -> None:
        self._put(RESULT_PREFIX + key, json.dumps(entry), ttl_seconds)

    def hit(self, key: str, window_seconds: float) -> Hit:
        start = _window_of(self._now(), window_seconds)
        k = _counter_key(key, start)
        with self._lock:
            entry = self._entries.get(k)
            count = (int(entry[1]) if entry and self._now() < entry[0] else 0) + 1
        self._put(k, str(count), window_seconds)
        return Hit(count, start + window_seconds)

    def mark(self, key: str, ttl_seconds: float) -> None:
        self._put(MARK_PREFIX + key, _js_number(self._now() + ttl_seconds), ttl_seconds)

    def marked(self, key: str) -> bool:
        return _mark_holds(self._get(MARK_PREFIX + key), self._now())

    def __len__(self) -> int:
        return len(self._entries)


RedisCommand = Callable[[list[str]], Any]
"""One Redis command, sent with the customer's own client: ``lambda args: r.execute_command(*args)``."""


class _RedisStore:
    """The customer's Redis (D67, D136): results with ``SET ... EX``, counters with ``INCR`` and ``EXPIRE``."""

    def __init__(self, send: RedisCommand, now: Callable[[], float] | None = None) -> None:
        self._send = send
        self._now_s = now or time.time

    def __repr__(self) -> str:
        return f"{type(self).__name__}()"

    def _cmd(self, args: list[str], *, write: bool = False) -> Any:
        return self._send(args)

    def get_result(self, key: str) -> dict[str, Any] | None:
        return _read_entry(_text(self._cmd(["GET", RESULT_PREFIX + key])), self._now_s())

    def put_result(self, key: str, entry: dict[str, Any], ttl_seconds: float) -> None:
        self._cmd(
            ["SET", RESULT_PREFIX + key, json.dumps(entry, separators=(",", ":")), "EX", _ex(ttl_seconds)],
            write=True,
        )

    def hit(self, key: str, window_seconds: float) -> Hit:
        start = _window_of(self._now_s(), window_seconds)
        k = _counter_key(key, start)
        count = int(_text(self._cmd(["INCR", k])) or "0")
        if count == 1:
            self._cmd(["EXPIRE", k, str(math.ceil(window_seconds))])
        return Hit(count, start + window_seconds)

    def mark(self, key: str, ttl_seconds: float) -> None:
        self._cmd(
            ["SET", MARK_PREFIX + key, _js_number(self._now_s() + ttl_seconds), "EX", _ex(ttl_seconds)],
            write=True,
        )

    def marked(self, key: str) -> bool:
        return _mark_holds(_text(self._cmd(["GET", MARK_PREFIX + key])), self._now_s())


def redis_store(send: RedisCommand, *, now: Callable[[], float] | None = None) -> Store:
    """The customer's own Redis, through a function that sends one command and returns its answer."""
    return _RedisStore(send, now)


class _OnTheLoop(Exception):
    """A read asked on the event loop's own thread, which must never wait on the network."""


AsyncRedisCommand = Callable[[list[str]], Awaitable[Any]]


class _AsyncRedisStore(_RedisStore):
    """An asyncio client's commands, sent on the app's loop from the SDK's threads.

    Called off the loop (``adecide`` and the other ``a``-calls run the SDK
    there), a command is sent on the loop and its answer awaited within the
    store's time limit. Called on the loop's own thread, a write is sent
    without waiting and a read is not made (nothing held, S7): the loop never
    waits on the network.
    """

    def __init__(self, send: AsyncRedisCommand, now: Callable[[], float] | None = None) -> None:
        super().__init__(send, now)  # type: ignore[arg-type]
        self._async_send = send
        self._loop: asyncio.AbstractEventLoop | None = None
        self._pending: set[asyncio.Future[Any]] = set()

    def bind(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def _cmd(self, args: list[str], *, write: bool = False) -> Any:
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is not None:
            self._loop = running
            if not write:
                raise _OnTheLoop()
            task = asyncio.ensure_future(self._async_send(args))
            self._pending.add(task)
            task.add_done_callback(self._settled)
            return None
        if self._loop is None or self._loop.is_closed():
            raise RuntimeError("no event loop to send on")
        future = asyncio.run_coroutine_threadsafe(_awaited(self._async_send(args)), self._loop)
        try:
            return future.result(STORE_TIMEOUT_MS / 1000)
        except BaseException:
            future.cancel()
            raise

    def _settled(self, task: asyncio.Future[Any]) -> None:
        self._pending.discard(task)
        if not task.cancelled():
            task.exception()  # read, so a failed write is never reported as unhandled


async def _awaited(awaitable: Awaitable[Any]) -> Any:
    return await awaitable


def async_redis_store(send: AsyncRedisCommand, *, now: Callable[[], float] | None = None) -> Store:
    """The customer's own Redis through an asyncio client: ``send`` is a coroutine function of one command."""
    return _AsyncRedisStore(send, now)


# The calls to a store that may not answer wait on their own threads, so a deadline bounds each one.
_calls = concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="agentcredia-store")


class GuardedStore:
    """Any adapter, held to the contract's time limit and never raising (S7).

    A store that fails or does not answer in time holds nothing, keeps
    nothing, and counts every request as the first, so the request is
    allowed. The memory store answers at once and is called directly.
    """

    def __init__(
        self, store: Any, now: Callable[[], float], timeout_ms: float = STORE_TIMEOUT_MS
    ) -> None:
        self.inner = store
        self._now_ms = now
        self._timeout = timeout_ms / 1000
        self._direct = isinstance(store, MemoryStore)

    def __repr__(self) -> str:
        return f"GuardedStore({self.inner!r})"

    def bind(self, loop: asyncio.AbstractEventLoop) -> None:
        if isinstance(self.inner, _AsyncRedisStore):
            self.inner.bind(loop)

    def _call(self, fn: Callable[..., Any], *args: Any) -> Any:
        if self._direct or isinstance(self.inner, _AsyncRedisStore):
            # An asyncio store bounds its own wait, on the loop.
            return fn(*args)
        future = _calls.submit(fn, *args)
        try:
            return future.result(self._timeout)
        except BaseException:
            future.cancel()
            raise

    def get_result(self, key: str) -> dict[str, Any] | None:
        try:
            got = self._call(self.inner.get_result, key)
            return got if isinstance(got, dict) else None
        except Exception:
            return None

    def put_result(self, key: str, entry: dict[str, Any], ttl_seconds: float) -> None:
        try:
            self._call(self.inner.put_result, key, entry, ttl_seconds)
        except Exception:
            return

    def hit(self, key: str, window_seconds: float) -> Hit:
        try:
            got = self._call(self.inner.hit, key, window_seconds)
            if isinstance(got, Hit):
                return got
        except Exception:
            pass
        now_s = self._now_ms() / 1000
        return Hit(1, _window_of(now_s, window_seconds) + window_seconds)

    def mark(self, key: str, ttl_seconds: float) -> None:
        try:
            self._call(self.inner.mark, key, ttl_seconds)
        except Exception:
            return

    def marked(self, key: str) -> bool:
        # Unreachable: nothing is treated as held (S7), so no pass is either.
        try:
            return self._call(self.inner.marked, key) is True
        except Exception:
            return False


@dataclass(frozen=True)
class RateLimitAnswer:
    allowed: bool
    retry_after_seconds: int | None = None


def rate_limit(store: Store, key: str, per_minute: int, now: Callable[[], float] | None = None) -> RateLimitAnswer:
    """A rate limit of ``per_minute`` on a key: allowed while under it, else when to try again."""
    h = store.hit(key, 60)
    if h.count <= per_minute:
        return RateLimitAnswer(True)
    now_s = (now or time.time)()
    return RateLimitAnswer(False, max(1, math.ceil(h.reset_at - now_s)))
