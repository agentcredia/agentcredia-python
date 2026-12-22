"""The client: what is sent, and the decision on an enforcing route (plan 07 G4; S9, D64, D133).

``capture`` queues a request's facts and returns at once: the queue is sent
on its own thread, in batches, after the response, and never in the
request's way (S9). ``decide`` is the one call in the request path: on a
route that does not enforce it answers allow at once and asks nothing; with
a result held for the visitor it decides from the policy copy in memory;
else it asks ``/v1/decision`` within the route's own time (never above
2,000 ms), and without an answer in time the route's failure setting
applies. ``adecide`` runs the same call off an async app's event loop, so
the loop never waits on the network (D189).

Nothing here raises into the customer's request, and nothing is logged.
"""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import hashlib
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

from . import _constants as K
from .config import AgentCrediaConfigError, AgentCrediaRequestError, Config, resolve_config
from .contract import (
    json_dumps,
    js_length,
    borrowed_of_decision,
    borrowed_of_token,
    held_decision_facts_of,
    match_result_of_decision,
    match_result_of_token,
    read_decision_answer,
    read_review_status,
    read_session_cookie,
    strip_control_characters,
)
from .http import Transport, urllib_transport, with_user_agent
from .identifiers import _ABSENT, customer_code_of, customer_facts_of, declaration_of
from .policy_copy import PolicyCopyKeeper
from .queue import (
    BatchSender,
    CircuitBreaker,
    EventQueue,
    RetryPolicy,
    default_random,
    iso_ms,
    now_ms,
    retry_delay_ms,
    utf8_bytes,
)
from .reports import DecisionReporter
from .request import Incoming, RequestReader, is_page_request, path_of
from .tag_path import TagForwarder
from .store import GuardedStore, MemoryStore, Store
from .tag import TagCookieReader, cookie_values
from .verifier import read_signatures

SDK_NAME = "agentcredia-server-python"
SDK_VERSION = "0.2.0"
_SENT_AT_SHAPE = "2000-01-01T00:00:00.000Z"
_HELD_SECONDS = K.TOKEN["lifetimeSeconds"]
_P = K.POLICY
_SC = K.SENDER_COUNTS
_DELETION_ID = re.compile(r"[0-9A-HJKMNP-TV-Z]{26}")

# The calls in the request path wait on their own threads, so a deadline bounds the call and the answer together.
_calls = concurrent.futures.ThreadPoolExecutor(max_workers=16, thread_name_prefix="agentcredia-decide")


@dataclass
class RouteDecision:
    """What a route should do with this request, and how that was reached."""

    action: dict[str, Any]
    #: not_enforced, not_enforcing, paused, held, decision, fallback or proceed
    by: str
    fallback: bool = False
    #: timeout, unavailable, refused or unreadable, when the call failed
    failure: str | None = None
    decision_id: str | None = None
    policy: dict[str, Any] | None = None


def _proceeding(by: str, failure: str | None = None, decision_id: str | None = None) -> RouteDecision:
    return RouteDecision({"action": "allow"}, by, False, failure, decision_id, None)


def decision_action_of(a: dict[str, Any]) -> dict[str, Any]:
    """A policy's action as a decision names it."""
    if a["action"] == "rate_limit":
        return {"action": "rate_limit", "perMinute": a["perMinute"]}
    return {"action": a["action"]}


def fallback_action_of(f: dict[str, Any]) -> dict[str, Any]:
    if f["action"] == "rate_limit":
        return {"action": "rate_limit", "perMinute": f["perMinute"]}
    if f["action"] == "unavailable":
        return {"action": "unavailable", "retryAfterSeconds": f["retryAfterSeconds"]}
    return {"action": "challenge"}


def sender_counts_report(pending: dict[str, Any]) -> dict[str, Any] | None:
    """The counts block an SDK sends from its pending counts (plan 04 G4; plan 07 G12; D73, D198).

    Each count at most the contract's largest, the rest for the next report;
    ``decisionErrors`` always present; nothing when every count is 0. The
    shared fixture ``sender-counts.json`` holds this to the Node SDK's.
    """
    cap = _SC["max"]
    errors = _SC["decisionErrorsField"]
    dropped = pending.get("dropped") or {}
    block = {
        "sdk": pending["sdk"],
        "sent": min(pending["sent"], cap),
        "rejected": min(pending["rejected"], cap),
        "dropped": {r: min(dropped.get(r, 0), cap) for r in _SC["dropReasons"]},
        errors: min(pending.get(errors, 0), cap),
    }
    # Events the collector answered excluded (plan 26): sent only when not 0.
    excluded = min(pending.get(_SC["excludedField"], 0), cap)
    if excluded > 0:
        block[_SC["excludedField"]] = excluded
    # What it held back while paused (plan 32 B2): sent only when there are some.
    held = min(pending.get(_SC["heldField"], 0), cap)
    if held > 0:
        block[_SC["heldField"]] = held
    agents = held_agents_report(pending.get(_SC["heldAgentsField"]) or [])
    if agents:
        block[_SC["heldAgentsField"]] = agents
    empty = (
        block["sent"] == 0
        and block["rejected"] == 0
        and block[errors] == 0
        and excluded == 0
        and held == 0
        and not agents
        and not any(block["dropped"].values())
    )
    return None if empty else block


def held_agents_report(tally: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The block's ``heldAgents`` (plan 32 B2): most frequent first, then by User-Agent, as the contract's."""
    cap = _SC["max"]
    most = _SC["heldUserAgentMax"]
    kept = [a for a in tally if a["n"] > 0 and a["userAgent"]]
    kept.sort(key=lambda a: (-a["n"], a["userAgent"]))
    return [{"userAgent": a["userAgent"][:most], "n": min(a["n"], cap)} for a in kept[: _SC["heldAgentsMax"]]]


def route_timeout_ms(timeout_ms: float) -> int:
    try:
        whole = int(timeout_ms)
    except (TypeError, ValueError, OverflowError):
        whole = 0
    return min(_P["timeoutMaxMs"], max(_P["timeoutMinMs"], whole))


@dataclass
class Stats:
    sent: int = 0
    rejected: int = 0
    # Events the collector answered excluded: left untracked by the company's own settings, or a
    # prefetch (plan 26; D362). Not an error and never retried.
    excluded: int = 0
    dropped: dict[str, int] = field(
        default_factory=lambda: {
            "queue_full": 0,
            "too_large": 0,
            "invalid": 0,
            "send_failed": 0,
            "refused": 0,
            "paused": 0,
        }
    )
    stopped: bool = False
    # Decisions the SDK could not make for an error of its own, before the route's settings were
    # read: each request went on, on a fail-closed route too, and on_problem was told (D196 d).
    decision_errors: int = 0


class Client:
    """Starts the SDK. Raises ``AgentCrediaConfigError`` when a key is missing or malformed."""

    def __init__(
        self,
        *,
        secret_key: str | None = None,
        source_key: str | None = None,
        environment: str | None = None,
        endpoint: str | None = None,
        actor_endpoint: str | None = None,
        api_endpoint: str | None = None,
        tag_endpoint: str | None = None,
        tag_path: str | None = None,
        routes: Sequence[Any] = (),
        page_requests: bool = True,
        proxy: dict[str, Any] | None = None,
        host_header: str | None = None,
        caller_code: tuple[str, Callable[[Incoming], str | None]] | None = None,
        tag_on_pages: bool = False,
        identifier_secret: str | None = None,
        policies: bool = False,
        store: Store | None = None,
        on_problem: Callable[[dict[str, Any]], None] | None = None,
        max_queued: int = 1000,
        max_events: int | None = None,
        max_batch_bytes: int | None = None,
        flush_interval_s: float = 5.0,
        counts_interval_s: float = 60.0,
        timeout_s: float = 10.0,
        retry: RetryPolicy | None = None,
        failure_threshold: int = 3,
        cool_down_s: float = 30.0,
        pause_recheck_s: float = 15 * 60,
        env: dict[str, str] | None = None,
        transport: Transport | None = None,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
        random: Callable[[], float] | None = None,
        background: bool = True,
    ) -> None:
        self.config: Config = resolve_config(
            secret_key=secret_key,
            source_key=source_key,
            environment=environment,
            endpoint=endpoint,
            actor_endpoint=actor_endpoint,
            api_endpoint=api_endpoint,
            tag_endpoint=tag_endpoint,
            env=env,
        )
        if identifier_secret is not None and (
            not isinstance(identifier_secret, str)
            or js_length(identifier_secret) < K.CUSTOMER["secretMinLength"]
        ):
            raise AgentCrediaConfigError(
                f"identifier_secret must be at least {K.CUSTOMER['secretMinLength']} characters"
            )
        self._identifier_secret = identifier_secret
        self._reader = RequestReader(
            routes=routes,
            page_requests=page_requests,
            proxy=proxy,
            host_header=host_header,
            caller_code=caller_code,
            tag_on_pages=tag_on_pages,
        )
        # Every call the SDK makes names it, whichever transport it was given.
        self._transport = with_user_agent(transport or urllib_transport, f"{SDK_NAME}/{SDK_VERSION}")
        # The browser tag's same-origin path, when ``tag_path`` is set (plan 05 E2; plan 07 G11).
        self.tag_paths: TagForwarder | None = (
            None
            if tag_path is None
            else TagForwarder(
                tag_path,
                self.config.secret_key,
                self.config.events_url,
                self.config.result_url,
                self._transport,
                version=SDK_VERSION,
                tag_files_origin=self.config.tag_files_origin,
            )
        )
        self._now = clock or now_ms
        self._sleep = sleep or time.sleep
        self._random = random or default_random
        self._tag = TagCookieReader(
            self.config.source_key, self.config.token_keys_url, self._transport, self._now
        )
        self._copy = PolicyCopyKeeper(
            self.config.policy_copy_url,
            self.config.secret_key,
            self._transport,
            paused_interval_s=pause_recheck_s,
        )
        self._policies = policies
        self._store = GuardedStore(store if store is not None else MemoryStore(self._now), self._now)
        limits = K.LIMITS
        self._head_text = (
            f'{{"version":{K.ENVELOPE["version"]},"sentAt":%s,'
            f'{json_dumps(K.KEYS["publicKeyField"])}:{json_dumps(self.config.source_key)},%s"events":['
        )
        # The SDK's own counts (plan 04 G4; plan 07 G11): reported in the envelope until kept.
        self._sdk = f"{SDK_NAME}/{SDK_VERSION}"
        self._pending = self._counts_of(0)
        # The User-Agents of the requests held back while paused (plan 32 B2), bounded.
        self._held_agents: dict[str, int] = {}
        self._counts_interval_ms = counts_interval_s * 1000
        self._last_report_at = (clock or now_ms)()
        # Every batch has room for the counts at their largest.
        envelope_bytes = utf8_bytes(self._head(_SENT_AT_SHAPE, self._counts_of(_SC["max"])) + "]}")
        self._queue = EventQueue(
            max_queued,
            min(max_events or limits["maxEvents"], limits["maxEvents"]),
            min(max_batch_bytes or limits["maxBatchBytes"], limits["maxBatchBytes"]),
            envelope_bytes,
        )
        self._retry = retry or RetryPolicy()
        self._sender = BatchSender(
            self.config.events_url,
            self.config.secret_key,
            f"{SDK_NAME}/{SDK_VERSION}",
            timeout_s,
            self._retry,
            self._transport,
            self._sleep,
            self._random,
            self._now,
        )
        self._reporter = DecisionReporter(
            self.config.decision_reports_url, self.config.secret_key, self._transport
        )
        self._breaker = CircuitBreaker(failure_threshold, int(cool_down_s * 1000), self._now)
        self.stats = Stats()
        self._on_problem = on_problem
        self._pause_recheck_ms = pause_recheck_s * 1000
        self._paused_until: float | None = None
        self._qlock = threading.Lock()
        self._send_lock = threading.Lock()
        self._wake = threading.Event()
        self._closed = threading.Event()
        self._flush_interval = flush_interval_s
        self._review_asked: dict[str, tuple[float, dict[str, Any] | None]] = {}
        self._thread: threading.Thread | None = None
        if background:
            self._thread = threading.Thread(target=self._run, name="agentcredia-sender", daemon=True)
            self._thread.start()
            if policies:
                self._copy.start()

    def __repr__(self) -> str:  # never a key
        return f"Client(environment={self.config.environment!r})"

    # --- what is sent ---------------------------------------------------------

    def _head(self, sent_at: str, counts: dict[str, Any] | None = None) -> str:
        block = f"{json_dumps(_SC['field'])}:{json_dumps(counts)}," if counts else ""
        return self._head_text % (json_dumps(sent_at), block)

    def _counts_of(self, n: int) -> dict[str, Any]:
        return {
            "sdk": self._sdk,
            "sent": n,
            "rejected": n,
            "dropped": {r: n for r in _SC["dropReasons"]},
            _SC["decisionErrorsField"]: n,
            _SC["excludedField"]: n,
            _SC["heldField"]: n,
        }

    def _hold(self, user_agent: str | None, n: int = 1) -> None:
        """Requests held back while paused (plan 32 B2): counted, and a bounded tally of their User-Agents."""
        if n <= 0:
            return
        self._pending[_SC["heldField"]] += n
        if not user_agent:
            return
        ua = user_agent[: _SC["heldUserAgentMax"]]
        if ua in self._held_agents or len(self._held_agents) < _SC["heldAgentsTracked"]:
            self._held_agents[ua] = self._held_agents.get(ua, 0) + n

    def _held_kept(self, block: dict[str, Any]) -> None:
        """The collector counted the block's held requests and their User-Agents: those are cleared."""
        self._pending[_SC["heldField"]] -= block.get(_SC["heldField"], 0)
        for a in block.get(_SC["heldAgentsField"], []):
            left = self._held_agents.get(a["userAgent"], 0) - a["n"]
            if left > 0:
                self._held_agents[a["userAgent"]] = left
            else:
                self._held_agents.pop(a["userAgent"], None)

    def _drop(self, reason: str, n: int = 1) -> None:
        if n > 0:
            self.stats.dropped[reason] = self.stats.dropped.get(reason, 0) + n
            self._pending["dropped"][reason] += n

    def _accepted(self, n: int) -> None:
        self.stats.sent += n
        self._pending["sent"] += n

    def _rejected_for(self, n: int) -> None:
        self.stats.rejected += n
        self._pending["rejected"] += n

    def _excluded_for(self, n: int) -> None:
        self.stats.excluded += n
        self._pending[_SC["excludedField"]] += n

    def _counts_report(self) -> dict[str, Any] | None:
        """What the next send reports: the pending counts, each at most the contract's largest."""
        held_agents = [{"userAgent": ua, "n": n} for ua, n in self._held_agents.items()]
        return sender_counts_report({**self._pending, _SC["heldAgentsField"]: held_agents})

    def _kept(self, block: dict[str, Any]) -> None:
        self._pending["sent"] -= block["sent"]
        self._pending["rejected"] -= block["rejected"]
        self._pending[_SC["decisionErrorsField"]] -= block.get(_SC["decisionErrorsField"], 0)
        self._pending[_SC["excludedField"]] -= block.get(_SC["excludedField"], 0)
        for r in _SC["dropReasons"]:
            self._pending["dropped"][r] -= block["dropped"][r]
        self._held_kept(block)

    def _input_of(
        self, request: Incoming, route_name: str | None, no_route: bool, always: bool
    ) -> dict[str, Any] | None:
        read = self._reader.read(request, always=always)
        if read is None:
            return None
        cookies = request.headers.get("cookie")
        tag = self._tag.read("; ".join(cookies) if cookies else None)
        if route_name:
            read["routeName"] = route_name
        elif no_route:
            read["noRoute"] = True
        if tag.get("sessionId") and not read.get("sessionId"):
            read["sessionId"] = tag["sessionId"]
        facts = {**read["facts"], **tag.get("facts", {})}
        customer = customer_facts_of(self._identifier_secret, request.identified)
        if customer:
            facts[K.CUSTOMER["factsKey"]] = customer
        if request.declared:
            facts[K.DECLARATION["factsKey"]] = request.declared
        read["facts"] = facts
        return read

    def _event_of(self, kind: str, data: dict[str, Any]) -> dict[str, Any]:
        event: dict[str, Any] = {
            "id": f"evt_{uuid.uuid4().hex}",
            "kind": kind,
            "occurredAt": iso_ms(self._now()),
        }
        if data.get("sessionId"):
            event["sessionId"] = data["sessionId"]
        if self.config.environment:
            event["environment"] = self.config.environment
        if data.get("route"):
            event["route"] = data["route"]
        if kind == "request":
            raw = data.get("routeName")
            name = strip_control_characters(raw).strip() if isinstance(raw, str) else ""
            if name and js_length(raw) <= K.LIMITS["maxRouteLength"]:  # type: ignore[arg-type]
                event["routeName"] = name
            elif data.get("noRoute") is True:
                event["noRoute"] = True
        event["facts"] = data.get("facts", {})
        return event

    def capture(self, request: Incoming, route_name: str | None = None, *, no_route: bool = False) -> None:
        """Queues the request's facts when it is one the SDK sends. Returns at once; never raises."""
        try:
            if request.decided or self.stats.stopped:
                return
            if self._is_paused():
                # Held back, and told the collector at the next try (plan 32 B2).
                self._hold(request.header("user-agent"))
                return
            data = self._input_of(request, route_name, no_route, always=False)
            if data is None:
                return
            text = json_dumps(self._event_of("request", data))
            with self._qlock:
                outcome = self._queue.push(text)
                full = self._queue.has_full_batch()
            if outcome != "queued":
                self._drop(outcome)
            elif full:
                self._wake.set()
        except Exception:
            return

    def _no_decision(self, request: Incoming, failure: dict[str, Any]) -> None:
        """Queues a request whose decision could not be had, the failure on its event (D193). Never raises."""
        try:
            if request.decided or self.stats.stopped or self._is_paused():
                return
            data = self._input_of(request, failure["route"], False, always=True)
            request.decided = True
            if data is None:
                return
            data["facts"] = {**data["facts"], K.NO_DECISION["factsKey"]: failure}
            text = json_dumps(self._event_of("request", data))
            with self._qlock:
                outcome = self._queue.push(text)
                full = self._queue.has_full_batch()
            if outcome != "queued":
                self._drop(outcome)
            elif full:
                self._wake.set()
        except Exception:
            return

    def _held_decision(self, request: Incoming, held: dict[str, Any]) -> None:
        """Queues a request the SDK decided from a held result, the action on its event (plan 10 C8). Never raises."""
        try:
            if request.decided or self.stats.stopped or self._is_paused():
                return
            data = self._input_of(request, held["route"], False, always=True)
            request.decided = True
            if data is None:
                return
            data["facts"] = {**data["facts"], K.HELD_DECISION["factsKey"]: held}
            text = json_dumps(self._event_of("request", data))
            with self._qlock:
                outcome = self._queue.push(text)
                full = self._queue.has_full_batch()
            if outcome != "queued":
                self._drop(outcome)
            elif full:
                self._wake.set()
        except Exception:
            return

    def _problem(self, code: str, status: int | None = None) -> None:
        """Tells the customer's ``on_problem``, never with a key, an event or a body; never raises."""
        if self._on_problem is None:
            return
        try:
            self._on_problem({"code": code, **({"status": status} if status is not None else {})})
        except Exception:
            return

    def _is_paused(self) -> bool:
        if self._paused_until is not None and self._now() >= self._paused_until:
            self._paused_until = None
        return self._paused_until is not None

    def _pause(self) -> None:
        self._paused_until = self._now() + self._pause_recheck_ms
        self._problem("paused")
        with self._qlock:
            cleared = self._queue.clear()
        self._drop("paused", cleared)
        self._hold(None, cleared)

    def _drain(self, force: bool) -> None:
        while not self.stats.stopped and not self._is_paused():
            with self._qlock:
                size = len(self._queue)
                with_events = size > 0 and (force or self._queue.has_full_batch())
            counts_time = self._closed.is_set() or self._now() - self._last_report_at >= self._counts_interval_ms
            # On a batch too, at most every so often, and on close (plan 35 I1): a
            # long-running server's counts lose nothing by waiting the minute.
            counts = self._counts_report() if counts_time else None
            # Counts alone go out at most every so often, and on close (plan 04 G4).
            counts_due = not with_events and force and size == 0 and counts_time
            if not with_events and not (counts_due and counts):
                return
            if not self._breaker.allows():
                return
            batch = None
            if with_events:
                with self._qlock:
                    batch = self._queue.take()
                if batch is None:
                    return
            events = batch.events if batch else []
            body = f"{self._head(iso_ms(self._now()), counts)}{','.join(events)}]}}".encode("utf-8")
            if counts:
                self._last_report_at = self._now()
            outcome = self._sender.send(body, len(events))
            kind = outcome["kind"]
            if kind == "sent":
                self._breaker.success()
                self._copy.stopped_by_collector(outcome["enforcementOff"])
                # The collector took a send, so the plan is no longer paused: a copy still
                # saying paused is asked for now, not at its slow paused pace (plan 32 A2).
                held = self._copy.current()
                if self._policies and held is not None and held.get("status") == "paused":
                    self._copy.refresh_soon()
                if counts and outcome.get("countsKept") is not False:
                    self._kept(counts)
                # Never more than were sent: an answer that says so cannot make the counts run on.
                self._accepted(min(outcome["accepted"], len(events)))
                again: list[tuple[str, int]] = []
                paused_now = False
                for r in outcome["rejected"]:
                    if batch is None or not 0 <= r["index"] < len(events):
                        continue
                    tries = batch.attempts[r["index"]] + 1
                    if r["code"] == "paused":
                        paused_now = True
                        self._drop("paused")
                    elif r["code"] == _SC["excludedCode"]:
                        # Left untracked by the company's own settings (plan 26): final, never a loss.
                        self._excluded_for(1)
                    elif r["code"] not in K.ENVELOPE["retryableRejections"]:
                        self._rejected_for(1)
                    elif tries < self._retry.max_attempts:
                        again.append((events[r["index"]], tries))
                    else:
                        self._drop("send_failed")
                if paused_now:
                    self._pause()
                    return
                if again:
                    with self._qlock:
                        self._queue.requeue(again)
                    tries = max(t for _, t in again)
                    self._sleep(retry_delay_ms(self._retry, tries, None, self._random) / 1000)
                if not events:
                    return
            elif kind == "refused":
                self._breaker.success()
                self._drop("refused", len(events))
                if not events:
                    return
            elif kind == "paused":
                self._drop("paused", len(events))
                if counts and outcome.get("heldKept"):
                    self._held_kept(counts)
                self._pause()
                return
            elif kind == "stop":
                self.stats.stopped = True
                self._problem("stopped", outcome.get("status"))
                with self._qlock:
                    cleared = self._queue.clear()
                self._drop("refused", len(events) + cleared)
                return
            else:
                was_open = self._breaker.is_open
                self._breaker.failure()
                if not was_open and self._breaker.is_open:
                    self._problem("breaker_open")
                self._drop("send_failed", len(events))
                if not events:
                    return

    def _run(self) -> None:
        while not self._closed.is_set():
            woken = self._wake.wait(self._flush_interval)
            self._wake.clear()
            if self._closed.is_set():
                return
            self.flush(force=not woken)

    def flush(self, timeout_s: float | None = None, *, force: bool = True) -> None:
        """Sends what is queued now, on the calling thread. Never raises."""
        if not self._send_lock.acquire(timeout=-1 if timeout_s is None else timeout_s):
            return
        try:
            self._drain(force)
        except Exception:
            pass
        finally:
            self._send_lock.release()
        self._reporter.flush()

    def close(self, timeout_s: float = 5.0) -> None:
        """Stops the threads and sends what is queued, within ``timeout_s``."""
        self._closed.set()
        self._wake.set()
        self._copy.close()
        self._tag.close()
        done = threading.Event()

        def last() -> None:
            self.flush(timeout_s)
            done.set()

        threading.Thread(target=last, name="agentcredia-close", daemon=True).start()
        done.wait(timeout_s)

    def queued(self) -> int:
        return len(self._queue)

    # --- the decision ---------------------------------------------------------

    def policy_mode(self) -> str:
        """observe (no copy yet), apply, or apply_none (paused or the stop switch)."""
        return self._copy.mode()

    def enforcement(self, route: str) -> dict[str, Any]:
        return self._copy.enforcement(route)

    # --- the customer's own identifiers (plan 07 G7) ------------------------

    def identify(
        self,
        request: Incoming,
        *,
        account_id: str | None = None,
        session_id: str | None = None,
        request_id: str | None = None,
    ) -> None:
        """Your own identifiers for a request: the account and session IDs sent only as
        one-way codes made with ``identifier_secret``, the request ID as given. Call it any
        time before the response ends. Never raises."""
        try:
            for key, value in (("accountId", account_id), ("sessionId", session_id), ("requestId", request_id)):
                if isinstance(value, str):
                    request.identified[key] = value
        except Exception:
            return

    def declare(self, request: Incoming, feature: Any = _ABSENT) -> None:
        """Your own AI feature acted on this request (D42): recorded as declared by your app.
        It changes no class (D162). ``feature`` names it (1 to 64 letters, digits, spaces and
        ``._-``); any other name is ignored. Never raises."""
        try:
            declared = declaration_of(feature)
            if declared is not None:
                request.declared = declared
        except Exception:
            return

    def _session_key(self, request: Incoming) -> str | None:
        """The key this visitor's state is held under, as the Node SDK makes it (D123, D125):
        the tag's session; else the customer's session, else account, as one-way codes."""
        now = self._now()
        for value in cookie_values("; ".join(request.headers.get("cookie", [])), K.SESSION["cookie"]):
            read = read_session_cookie(value, now)
            if read:
                return f"tag:{read['sessionId']}"

        def code(what: str, value: str) -> str:
            if self._identifier_secret:
                return customer_code_of(self._identifier_secret, what, value)
            digest = hashlib.sha256(f"{what}\u0000{value}".encode("utf-8")).digest()
            return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

        ids = request.identified
        if ids.get("sessionId"):
            return f"cs:{code('session', ids['sessionId'])}"
        if ids.get("accountId"):
            return f"ac:{code('account', ids['accountId'])}"
        return None

    def result_for(self, request: Incoming) -> dict[str, Any] | None:
        """The result held for this request: the tag's token for this visit, else one held for the visitor."""
        try:
            cookies = request.headers.get("cookie")
            tag = self._tag.read("; ".join(cookies) if cookies else None)
            key = self._session_key(request)
            entry = None if tag.get("result") or not key else self._store.get_result(f"b:{key}")
            held = match_result_of_token(tag["result"]) if tag.get("result") else (entry or {}).get("result")
            if not held:
                return None
            passed = bool(held.get("challengePassed")) or (key is not None and self._store.marked(f"cp:{key}"))
            return {**held, "challengePassed": passed}
        except Exception:
            return None

    def hold_result(self, request: Incoming, result: dict[str, Any], borrowed: dict[str, Any] | None = None) -> None:
        """Holds a result for this visitor, and the class its session lent it (D317) beside it."""
        try:
            key = self._session_key(request)
            if key:
                until = int(self._now() // 1000) + _HELD_SECONDS
                entry: dict[str, Any] = {"result": {**result, "challengePassed": False}, "until": until}
                if borrowed:
                    entry["borrowed"] = borrowed
                self._store.put_result(f"b:{key}", entry, _HELD_SECONDS)
        except Exception:
            return

    def borrowed_for(self, request: Incoming) -> dict[str, Any] | None:
        """The class this visitor's session lent the held result (plan 20 C3; D317), or None.

        The tag's token, when it is the result held, speaks for its own result; else
        the class held beside a decision answer's result. Never raises.
        """
        try:
            cookies = request.headers.get("cookie")
            tag = self._tag.read("; ".join(cookies) if cookies else None)
            if tag.get("result"):
                return borrowed_of_token(tag["result"].get("borrowed"))
            key = self._session_key(request)
            entry = self._store.get_result(f"b:{key}") if key else None
            return (entry or {}).get("borrowed") or None
        except Exception:
            return None

    # --- the applied and step-up reports (plan 07 G8; D68, D135) -----------------

    def _report(self, decision_id: str, kind: str, outcome: str | None = None) -> None:
        if self._reporter.report(decision_id, kind, outcome):
            self._wake.set()

    def report_applied(self, decision_id: str, applied: bool) -> None:
        """Whether the app applied the action of the decision ``decision_id``. Never waits or raises."""
        try:
            if K.DECISION_ID.test(decision_id) and isinstance(applied, bool):
                self._report(decision_id, "applied" if applied else "not_applied")
        except Exception:
            return

    def report_challenge(self, request: Incoming, outcome: str, decision_id: str | None = None) -> None:
        """The outcome of a step-up the app ran: passed, failed or abandoned.

        A pass is held for the visitor's session (D135), so ``result_for`` says
        ``challengePassed`` for the rest of it; with the decision's ID the outcome
        is also reported. Never waits or raises.
        """
        try:
            key = self._session_key(request)
            if outcome == "passed" and key:
                self._store.mark(f"cp:{key}", K.SESSION["idleMinutes"] * 60)
            # Only a report the service reads: one it refuses refuses its whole batch.
            if (
                isinstance(decision_id, str)
                and K.DECISION_ID.test(decision_id)
                and outcome in K.DECISION_REPORTS["challengeOutcomes"]
            ):
                self._report(decision_id, "challenge", outcome)
        except Exception:
            return

    # --- the same off an async app's event loop (plan 07 G9) ----------------------

    @property
    def store(self) -> GuardedStore:
        """The store the SDK holds results in, for ``rate_limit`` and the like; it never raises."""
        return self._store

    async def _off_the_loop(self, fn: Callable[..., Any], *args: Any) -> Any:
        self._store.bind(asyncio.get_running_loop())
        return await asyncio.to_thread(fn, *args)

    async def aresult_for(self, request: Incoming) -> dict[str, Any] | None:
        """``result_for`` off the event loop: an asyncio store is read without the loop waiting."""
        return await self._off_the_loop(self.result_for, request)  # type: ignore[no-any-return]

    async def ahold_result(
        self, request: Incoming, result: dict[str, Any], borrowed: dict[str, Any] | None = None
    ) -> None:
        await self._off_the_loop(self.hold_result, request, result, borrowed)

    async def aborrowed_for(self, request: Incoming) -> dict[str, Any] | None:
        """``borrowed_for`` off the event loop."""
        return await self._off_the_loop(self.borrowed_for, request)  # type: ignore[no-any-return]

    async def areport_challenge(self, request: Incoming, outcome: str, decision_id: str | None = None) -> None:
        await self._off_the_loop(self.report_challenge, request, outcome, decision_id)

    def decide(
        self,
        request: Incoming,
        route: str | None = None,
        *,
        method: str | None = None,
        route_kind: str | None = None,
    ) -> RouteDecision:
        """The decision for this request on ``route`` (the router's name, S10). Blocks at most the route's time."""
        try:
            if not route:
                return _proceeding("not_enforced")
            enforcement = self._copy.enforcement(route)
            if not enforcement["enforce"]:
                return _proceeding("not_enforcing" if enforcement["why"] == "apply_none" else "not_enforced")
            if self._is_paused():
                return _proceeding("paused")
            verb = (method or request.method or "GET").upper()
            path = path_of(request.target) or "/"
            kind = route_kind or ("page" if is_page_request(verb, request.header("accept"), path) else "endpoint")
            held = self.result_for(request)
            if held is not None:
                # A policy that reads a borrowed class reads the one held beside it (D317).
                borrowed = self.borrowed_for(request)
                local = self._copy.decide({"route": route, "routeKind": kind, "method": verb}, held, borrowed)
                if local is not None and local["action"]["action"] != "review":
                    policy = (
                        {
                            "id": local["policyId"],
                            "version": local["policyVersion"] or 1,
                            "ruleId": local["ruleId"],
                            "read": local.get("read") or "own",
                        }
                        if local["policyId"]
                        else None
                    )
                    # Reported on the request's event, so a decision record says what was
                    # done from memory (plan 10 C8; D398 point 13). Queued now, whatever the route.
                    facts = held_decision_facts_of(f"hld_{uuid.uuid4().hex}", route, kind, held, local)
                    if facts is not None:
                        self._held_decision(request, facts)
                    return RouteDecision(decision_action_of(local["action"]), "held", False, None, None, policy)
            settings = enforcement["settings"]

            def failed(failure: str) -> RouteDecision:
                if settings["onFailure"] == "fallback" and settings["fallback"]:
                    decision = RouteDecision(fallback_action_of(settings["fallback"]), "fallback", True, failure)
                else:
                    decision = _proceeding("proceed", failure)
                # The decision's result is Unassigned, could_not_assess; the failure is
                # recorded as its own status, and the interaction keeps the class of
                # its evidence (D64, D193). Queued now, whatever the route.
                self._no_decision(
                    request,
                    {
                        "id": f"nod_{uuid.uuid4().hex}",
                        "reason": failure,
                        "onFailure": "fallback" if decision.fallback else "proceed",
                        "route": route,
                        "routeKind": kind,
                        "action": dict(decision.action) if decision.fallback else {"action": "allow"},
                    },
                )
                return decision

            data = self._input_of(request, route, False, always=True)
            if data is None:
                return failed("unreadable")
            body = json_dumps(
                {
                    "version": K.DECISION["requestVersion"],
                    K.KEYS["publicKeyField"]: self.config.source_key,
                    "sentAt": iso_ms(self._now()),
                    "route": route,
                    "routeKind": kind,
                    "method": verb,
                    "event": self._event_of("request", data),
                }
            ).encode("utf-8")
            timeout = route_timeout_ms(settings["timeoutMs"]) / 1000
            headers = {
                "authorization": f"{K.KEYS['authScheme']} {self.config.secret_key}",
                "content-type": "application/json",
            }
            call = _calls.submit(self._transport, "POST", self.config.decision_url, headers, body, timeout)
            try:
                res = call.result(timeout=timeout)
            except concurrent.futures.TimeoutError:
                return failed("timeout")
            except TimeoutError:
                return failed("timeout")
            except Exception:
                return failed("unavailable")
            if res.status >= 500:
                return failed("unavailable")
            if res.status != 200:
                return failed("refused")
            answer = read_decision_answer(res.json())
            if answer is None:
                return failed("unreadable")
            # Answered: its evidence was filed with it, so it is not queued again (D133).
            request.decided = True
            if answer["status"] != "decided":
                by = "paused" if answer["status"] == "paused" else "not_enforcing"
                return _proceeding(by, decision_id=answer["decisionId"])
            result = match_result_of_decision(answer["result"])
            if result is not None:
                # The class the session lent it, where the answer said one (D317).
                self.hold_result(request, result, borrowed_of_decision(answer.get("borrowed")))
            return RouteDecision(
                answer["action"], "decision", answer["fallback"], None, answer["decisionId"], answer["policy"]
            )
        except Exception:
            # Never in the way: anything unforeseen lets the request go on, on a fail-closed
            # route too (D196 d); it is counted and told.
            self.stats.decision_errors += 1
            self._pending[_SC["decisionErrorsField"]] += 1
            self._problem("decision_error")
            return _proceeding("proceed", "unreadable")

    async def adecide(
        self,
        request: Incoming,
        route: str | None = None,
        *,
        method: str | None = None,
        route_kind: str | None = None,
    ) -> RouteDecision:
        """``decide`` off the event loop: an async app's loop never waits on the network."""
        self._store.bind(asyncio.get_running_loop())
        return await asyncio.to_thread(self.decide, request, route, method=method, route_kind=route_kind)

    # --- the network facts, and one visitor's deletion (plan 07 G11) ---------------

    def network(self, request: Incoming) -> dict[str, Any]:
        """The request's raw network facts, as the SDK sends them for its own requests (D10)."""
        return self._reader.network(request)

    def _api(self, method: str, url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        headers = {"authorization": f"{K.KEYS['authScheme']} {self.config.secret_key}", "accept": "application/json"}
        if body is not None:
            headers["content-type"] = "application/json"
        res = self._transport(method, url, headers, json_dumps(body).encode("utf-8") if body is not None else None, 10.0)
        answer = res.json()
        if not res.ok:
            error = answer.get("error") if isinstance(answer, dict) else None
            code = error.get("code") if isinstance(error, dict) else None
            raise AgentCrediaRequestError(res.status, code if isinstance(code, str) else None)
        if not isinstance(answer, dict):
            raise AgentCrediaRequestError(res.status, None)
        return answer

    def delete_visitor(
        self, *, account_id: str | None = None, session_id: str | None = None, tag_session_id: str | None = None
    ) -> dict[str, Any]:
        """Asks for one visitor's deletion (plan 06 H2; D175, D176), named by your account or session
        ID (sent only as the one-way code ``identifier_secret`` makes) or the tag's session ID. Needs a
        secret key with ``visitors:delete``, never given by default. Answers the deletion at once, with
        its ID; ``visitor_deletion(id)`` reads its state later. Raises ``AgentCrediaRequestError`` when
        refused, and waits on the network: call it off the request path."""
        if isinstance(tag_session_id, str):
            body = {"kind": "tag_session", "value": tag_session_id}
        else:
            if self._identifier_secret is None:
                raise AgentCrediaConfigError(
                    "identifier_secret is not set: it makes the code your account or session ID is known by"
                )
            if isinstance(account_id, str) and account_id != "":
                body = {"kind": "account", "value": customer_code_of(self._identifier_secret, "account", account_id)}
            elif isinstance(session_id, str) and session_id != "":
                body = {
                    "kind": "customer_session",
                    "value": customer_code_of(self._identifier_secret, "session", session_id),
                }
            else:
                raise AgentCrediaConfigError("name the visitor by account_id, session_id or tag_session_id")
        return self._api("POST", self.config.visitor_deletions_url, body)

    def visitor_deletion(self, deletion_id: str) -> dict[str, Any]:
        """A deletion's state: queued, running, done or failed, and what it found once done."""
        if not isinstance(deletion_id, str) or not _DELETION_ID.fullmatch(deletion_id):
            raise AgentCrediaConfigError("deletion_id is not a deletion ID")
        return self._api("GET", f"{self.config.visitor_deletions_url}/{deletion_id}")

    async def adelete_visitor(self, **who: str | None) -> dict[str, Any]:
        return await asyncio.to_thread(lambda: self.delete_visitor(**who))  # type: ignore[arg-type]

    async def avisitor_deletion(self, deletion_id: str) -> dict[str, Any]:
        return await asyncio.to_thread(self.visitor_deletion, deletion_id)

    # --- a request's signatures (plan 07 G10; D63) --------------------------------

    def signatures(self, request: Incoming) -> dict[str, Any]:
        """The request's Web Bot Auth signatures, verified here with the key material the policy
        copy carries: the key directory and key of each that verified, and how many did not. The
        SDK never fetches a key directory; with no copy, nothing verifies. No class is decided here.
        Memory only: no network call, never waits, never raises."""
        return read_signatures(
            request.method,
            request.target,
            request.headers,
            self._copy.current(),
            host_header=self._reader._host,
            now=self._now() // 1000,
        )

    # --- a review's status (plan 07 F1) ------------------------------------------

    def review_status(self, review_id: str) -> dict[str, Any] | None:
        """A review's status, asked at most every 5 seconds per review; None when it cannot be read."""
        try:
            if not K.SENDER_ID.test(review_id):
                return None
            now = self._now()
            last = self._review_asked.get(review_id)
            if last is not None and now - last[0] < K.REVIEW["pollSeconds"] * 1000:
                return last[1]
            res = self._transport(
                "GET",
                f"{self.config.reviews_url}/{review_id}",
                {"accept": "application/json", "authorization": f"{K.KEYS['authScheme']} {self.config.secret_key}"},
                None,
                K.POLICY_COPY["timeoutMs"] / 1000,
            )
            status = read_review_status(res.json()) if res.ok else None
            self._review_asked[review_id] = (now, status)
            return status
        except Exception:
            return None

    async def areview_status(self, review_id: str) -> dict[str, Any] | None:
        return await asyncio.to_thread(self.review_status, review_id)
