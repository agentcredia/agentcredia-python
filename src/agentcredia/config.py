"""The SDK's configuration: two keys, and where it sends (D146, D156).

The secret key never travels in clear text off this machine: every address
is ``https``, or plain ``http`` only to this machine.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Mapping
from urllib.parse import quote, urlsplit

from . import _constants as K
from .contract import is_well_formed_key


class AgentCrediaRequestError(Exception):
    """Our API refused a call the customer's code made (a visitor's deletion): its status and code."""

    def __init__(self, status: int, code: str | None) -> None:
        super().__init__(f"AgentCredia answered {status}" + (f" ({code})" if code else ""))
        self.status = status
        self.code = code


class AgentCrediaConfigError(Exception):
    """A key is missing or malformed, or an address is not one the SDK may use."""


ENVIRONMENTS: tuple[str, ...] = tuple(K.ENVELOPE["environments"])
_LOOPBACK = re.compile(r"(localhost|127(?:\.\d{1,3}){3}|\[::1\]|::1)", re.IGNORECASE | re.ASCII)


@dataclass(frozen=True)
class Config:
    secret_key: str
    source_key: str
    environment: str | None
    events_url: str
    decision_url: str
    token_keys_url: str
    policy_copy_url: str
    reviews_url: str
    decision_reports_url: str
    visitor_deletions_url: str = ""
    result_url: str = ""
    # The origin the tag's files are fetched from, for ``tag_path`` (plan 38 C2).
    tag_files_origin: str = ""

    def __repr__(self) -> str:  # never a key in a log line or a traceback
        return f"Config(environment={self.environment!r}, events_url={self.events_url!r})"


def _key(given: str | None, env: Mapping[str, str], variable: str, option: str, kind: str) -> str:
    prefix = K.KEYS["prefixes"][kind]
    value = given if given is not None else env.get(variable)
    if value is None or value == "":
        raise AgentCrediaConfigError(f"{variable} is not set: set it, or pass {option} when you start the SDK")
    if not is_well_formed_key(value, kind):  # type: ignore[arg-type]
        name = option if given is not None else variable
        what = "secret" if kind == "secret" else "source"
        raise AgentCrediaConfigError(
            f"{name} is not an AgentCredia {what} key: it should start {prefix} and be followed by 32 letters and digits"
        )
    return value


def _origin(value: str, option: str) -> str:
    try:
        url = urlsplit(value)
    except ValueError as e:
        raise AgentCrediaConfigError(f"{option} is not a URL") from e
    if url.scheme not in ("http", "https") or not url.hostname:
        raise AgentCrediaConfigError(f"{option} is not a URL")
    if url.scheme != "https" and not _LOOPBACK.fullmatch(url.hostname):
        raise AgentCrediaConfigError(f"{option} must be https (plain http only to this machine)")
    return f"{url.scheme}://{url.netloc}"


def resolve_config(
    *,
    secret_key: str | None = None,
    source_key: str | None = None,
    environment: str | None = None,
    endpoint: str | None = None,
    actor_endpoint: str | None = None,
    api_endpoint: str | None = None,
    tag_endpoint: str | None = None,
    env: Mapping[str, str] | None = None,
) -> Config:
    """The configuration, or ``AgentCrediaConfigError`` naming what is wrong (never a key's value)."""
    environ = os.environ if env is None else env
    secret = _key(secret_key, environ, K.KEYS["secretEnvVar"], "secret_key", "secret")
    source = _key(source_key, environ, K.KEYS["sourceEnvVar"], "source_key", "public")
    if environment is not None and environment not in ENVIRONMENTS:
        raise AgentCrediaConfigError(f"environment is not one of {', '.join(ENVIRONMENTS)}")
    collector = _origin(endpoint or K.URLS["collector"], "endpoint")
    actor = _origin(actor_endpoint or K.URLS["actor"], "actor_endpoint")
    api = _origin(api_endpoint or K.URLS["api"], "api_endpoint")
    tag = _origin(tag_endpoint or K.TAG_PATH["files"]["origin"], "tag_endpoint")
    p = K.PATHS
    return Config(
        secret_key=secret,
        source_key=source,
        environment=environment,
        events_url=f"{collector}{p['events']}",
        decision_url=f"{actor}{p['decision']}",
        token_keys_url=f"{actor}{p['tokenKeys']}",
        policy_copy_url=f"{actor}{p['policyCopy']}?{K.POLICY_COPY['sourceParam']}={quote(source, safe='')}",
        reviews_url=f"{actor}{p['reviewStatus']}",
        decision_reports_url=f"{actor}{p['decisionReports']}",
        visitor_deletions_url=f"{api}{p['visitorDeletions']}",
        result_url=f"{actor}{p['result']}",
        tag_files_origin=tag,
    )
