"""Web Bot Auth request signatures, verified in the customer's runtime (plan 07 G10; D09, D63; S11).

The same rules as ``packages/verifier``, which the Node SDK embeds, held to
the contract's shared fixture (``request-signatures.json``) that both pass:
every signature tagged ``web-bot-auth`` gets one record, ``verified``,
``invalid`` with its reason, or ``unverified`` (no key set in hand for its
URL, or no such key in it). Keys are looked up by the pair (directory URL,
key), from the key sets the policy copy carries; nothing is ever fetched
here. The RFC's published test keys are refused; the accepted lifetime is
capped from ``created``; there is no nonce store, so every record says a
replay inside the window was not excluded (D09).

Verifying is arithmetic, not a trust decision (D63): the answer is which key
directory and which key signed, never a class. Memory only, on
``cryptography``: no network call, and ``read_signatures`` never raises.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import time
from typing import Any, Callable, Mapping, Sequence, Union
from urllib.parse import SplitResult, parse_qsl, quote, urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from . import _constants as K
from .contract import js_length

_S = K.SIGNATURE
_REASONS = {r: r for r in [*_S["invalidReasons"], *_S["unverifiedReasons"]]}
VERIFIED, INVALID, UNVERIFIED = (_S["outcomes"][i] for i in range(3))
WEB_BOT_AUTH_TAG = _S["tag"]
KEY_DIRECTORY_PATH = _S["keyDirectoryPath"]

# The longest header value read; longer is refused as malformed.
MAX_FIELD_LENGTH = 8_192

# The test keys of RFC 9421 Appendix B, by thumbprint: their private halves are
# published, so a signature by one proves nothing (draft 6.8). The shared fixture
# names the same four.
TEST_KEY_THUMBPRINTS = {
    "BHj8s0GPnMEQtkaULIM-PLgEhLBbuGUQ1vMxmBWZzEo": "RFC 9421 B.1.1 RSA",
    "oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA": "RFC 9421 B.1.2 RSA-PSS",
    "ydQXMtvbsOsZyFir-Y7A8t7fKEM1gbKPvyFkdpu4fvI": "RFC 9421 B.1.3 ECC P-256",
    "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U": "RFC 9421 B.1.4 Ed25519",
}

BareItem = Union[str, int, bool]


# --- structured fields (RFC 8941, the part the signature headers use) ------------


class FieldError(Exception):
    pass


_KEY = re.compile(r"[a-z*][a-z0-9_\-.*]*", re.ASCII)
_PARAM = re.compile(r";\s*([a-z*][a-z0-9_\-.*]*)(?:=(\"(?:[^\"\\]|\\.)*\"|[^;\s]+))?")
_INTEGER = re.compile(r"-?[0-9]{1,15}")
_TOKEN = re.compile(r"[A-Za-z*][A-Za-z0-9:/!#$%&'*+\-.^_`|~]*", re.ASCII)
_COMPONENT = re.compile(
    r"\s*\"([^\"\\]*)\"((?:;[a-z*][a-z0-9_\-.*]*(?:=\"(?:[^\"\\]|\\.)*\"|=[^\s;\")]+)?)*)"
)
_STRING = re.compile(r"\"((?:[^\"\\]|\\[\"\\])*)\"", re.ASCII)
_BYTES = re.compile(r":([A-Za-z0-9+/]*={0,2}):", re.ASCII)
_UNESCAPE = re.compile(r"\\(.)")
_UNESCAPE_STRING = re.compile(r"\\([\"\\])")
_FOLD = re.compile(r"\s*\r?\n\s*")


def _trim(s: str) -> str:
    # JavaScript's trim: whitespace and line terminators at both ends.
    return s.strip(" \t\n\r\v\f\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff")


def split_dictionary(value: str) -> dict[str, str]:
    """A Dictionary split into members, label to the member's raw text; a bare member is ``?1``."""
    if js_length(value) > MAX_FIELD_LENGTH:
        raise FieldError("field too long")
    out: dict[str, str] = {}
    depth = 0
    in_string = in_bytes = False
    current: list[str] = []

    def push() -> None:
        m = _trim("".join(current))
        current.clear()
        if m == "":
            return
        eq, semi = m.find("="), m.find(";")
        is_boolean = eq == -1 or (semi != -1 and semi < eq)
        label = (m if semi == -1 else m[:semi]) if is_boolean else m[:eq]
        if not _KEY.fullmatch(label):
            raise FieldError("bad dictionary key")
        out[label] = ("?1" + ("" if semi == -1 else m[semi:])) if is_boolean else m[eq + 1 :]

    i = 0
    while i < len(value):
        ch = value[i]
        if in_string:
            current.append(ch)
            if ch == "\\":
                current.append(value[i + 1] if i + 1 < len(value) else "")
                i += 1
            elif ch == '"':
                in_string = False
            i += 1
            continue
        if in_bytes:
            current.append(ch)
            if ch == ":":
                in_bytes = False
            i += 1
            continue
        if ch == '"':
            in_string = True
        elif ch == ":":
            in_bytes = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            push()
            i += 1
            continue
        current.append(ch)
        i += 1
    if in_string or in_bytes or depth != 0:
        raise FieldError("unterminated")
    push()
    return out


def parse_parameters(text: str) -> dict[str, BareItem]:
    """``;a=1;b="x";c`` read into a map."""
    params: dict[str, BareItem] = {}
    rest = _trim(text)
    pos = 0
    while True:
        m = _PARAM.match(rest, pos)
        if not m:
            break
        pos = m.end()
        raw = m.group(2)
        v: BareItem
        if raw is None:
            v = True
        elif raw.startswith('"'):
            v = _UNESCAPE.sub(r"\1", raw[1:-1])
        elif _INTEGER.fullmatch(raw):
            v = int(raw)
        elif raw in ("?1", "?0"):
            v = raw == "?1"
        elif _TOKEN.fullmatch(raw):
            v = raw
        else:
            raise FieldError("bad parameter value")
        params[m.group(1)] = v
    if pos != len(rest):
        raise FieldError("bad parameters")
    return params


class Component:
    __slots__ = ("name", "params", "raw")

    def __init__(self, name: str, params: dict[str, BareItem], raw: str) -> None:
        self.name = name
        self.params = params
        self.raw = raw


def parse_signature_input(member: str) -> tuple[list[Component], dict[str, BareItem]]:
    """One Signature-Input member: ``("@authority" "a";key="x");created=1;...``."""
    text = _trim(member)
    close = text.find(")")
    if not text.startswith("(") or close == -1:
        raise FieldError("not an inner list")
    inner = text[1:close]
    components: list[Component] = []
    pos = 0
    while True:
        m = _COMPONENT.match(inner, pos)
        if not m:
            break
        pos = m.end()
        components.append(Component(m.group(1), parse_parameters(m.group(2) or ""), _trim(m.group(0))))
    if _trim(inner[pos:]) != "":
        raise FieldError("bad inner list")
    return components, parse_parameters(text[close + 1 :])


def parse_string(text: str) -> str | None:
    m = _STRING.fullmatch(_trim(text))
    return _UNESCAPE_STRING.sub(r"\1", m.group(1)) if m else None


def _node_base64(text: str) -> bytes:
    """Base64 as Node's Buffer reads it: padding optional, a lone last character dropped."""
    body = text.rstrip("=")
    if len(body) % 4 == 1:
        body = body[:-1]
    return base64.b64decode(body + "=" * (-len(body) % 4))


def parse_bytes(text: str) -> bytes | None:
    m = _BYTES.fullmatch(_trim(text))
    return _node_base64(m.group(1)) if m else None


# --- keys ------------------------------------------------------------------------------


def _b64url(text: Any) -> bytes:
    if not isinstance(text, str):
        raise ValueError("not base64url")
    body = text.rstrip("=")
    return base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))


def jwk_thumbprint(k: Mapping[str, Any]) -> str | None:
    """RFC 7638: the SHA-256 of the required members in order, base64url; None for a type not used."""
    kty = k.get("kty")
    names = (
        ("crv", "kty", "x")
        if kty == "OKP"
        else ("crv", "kty", "x", "y")
        if kty == "EC"
        else ("e", "kty", "n")
        if kty == "RSA"
        else None
    )
    if names is None or any(not isinstance(k.get(n), str) for n in names):
        return None
    text = json.dumps({n: k[n] for n in names}, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def algorithm_for(key: Mapping[str, Any], alg: str | None) -> str:
    """The algorithm to verify with; ``mismatch`` or ``unsupported`` when there is none."""
    kty, crv = key.get("kty"), key.get("crv")
    allowed = (
        ["ed25519"]
        if kty == "OKP" and crv == "Ed25519"
        else ["ecdsa-p256-sha256"]
        if kty == "EC" and crv == "P-256"
        else ["rsa-pss-sha512", "rsa-v1_5-sha256"]
        if kty == "RSA"
        else []
    )
    if not allowed:
        return "unsupported"
    if alg is None:
        return allowed[0]
    return alg if alg in allowed else "mismatch"


def verify_with(key: Mapping[str, Any], algorithm: str, data: bytes, signature: bytes) -> bool:
    """True when ``signature`` over ``data`` verifies with ``key``. Never raises."""
    try:
        if algorithm == "ed25519":
            Ed25519PublicKey.from_public_bytes(_b64url(key.get("x"))).verify(signature, data)
            return True
        if algorithm == "ecdsa-p256-sha256":
            if len(signature) != 64:
                return False
            numbers = ec.EllipticCurvePublicNumbers(
                int.from_bytes(_b64url(key.get("x")), "big"),
                int.from_bytes(_b64url(key.get("y")), "big"),
                ec.SECP256R1(),
            )
            der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
            numbers.public_key().verify(der, data, ec.ECDSA(hashes.SHA256()))
            return True
        if algorithm in ("rsa-pss-sha512", "rsa-v1_5-sha256"):
            public = rsa.RSAPublicNumbers(
                int.from_bytes(_b64url(key.get("e")), "big"), int.from_bytes(_b64url(key.get("n")), "big")
            ).public_key()
            if algorithm == "rsa-pss-sha512":
                public.verify(signature, data, padding.PSS(padding.MGF1(hashes.SHA512()), 64), hashes.SHA512())
            else:
                public.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
            return True
        return False
    except (InvalidSignature, ValueError, TypeError, OverflowError):
        return False
    except Exception:
        return False


# --- the message ------------------------------------------------------------------------

HeaderBag = Mapping[str, Union[str, Sequence[str], None]]


def normalize_headers(headers: HeaderBag) -> dict[str, str]:
    """Lower-case names, repeated values joined as HTTP joins them."""
    out: dict[str, str] = {}
    for k, v in headers.items():
        if v is None:
            continue
        value = v if isinstance(v, str) else ", ".join(v)
        name = k.lower()
        out[name] = f"{out[name]}, {value}" if name in out else value
    return out


class _Missing(Exception):
    pass


class _Unsupported(Exception):
    pass


_DEFAULT_PORTS = {"http": 80, "https": 443}


def _host_of(u: SplitResult) -> str:
    hostname = (u.hostname or "").lower()
    if ":" in hostname:
        hostname = f"[{hostname}]"
    port = u.port
    return hostname if port is None or port == _DEFAULT_PORTS.get(u.scheme.lower()) else f"{hostname}:{port}"


def _parse_url(url: str) -> SplitResult:
    u = urlsplit(_trim(url))
    if not u.scheme or not u.netloc:
        raise ValueError("not an absolute URL")
    u.port  # raises ValueError on a bad port
    return u


def _href(u: SplitResult) -> str:
    userinfo = ""
    if u.username is not None:
        userinfo = u.username + (f":{u.password}" if u.password is not None else "") + "@"
    query = f"?{u.query}" if u.query else ""
    fragment = f"#{u.fragment}" if u.fragment else ""
    return f"{u.scheme.lower()}://{userinfo}{_host_of(u)}{u.path or '/'}{query}{fragment}"


def _component_value(c: Component, msg: dict[str, Any]) -> str:
    for p in c.params:
        if p not in ("key", "req", "name"):
            raise _Unsupported(f"{c.raw}: parameter {p}")
    if c.name.startswith("@"):
        if c.name == "@status":
            if msg.get("status") is None:
                raise _Missing(c.raw)
            return str(msg["status"])
        if not msg.get("url"):
            raise _Missing(c.raw)
        u = _parse_url(msg["url"])
        path = u.path or "/"
        search = f"?{u.query}" if u.query else ""
        if c.name == "@method":
            return (msg.get("method") or "").upper()
        if c.name == "@authority":
            return _host_of(u)
        if c.name == "@scheme":
            return u.scheme.lower()
        if c.name == "@target-uri":
            return _href(u)
        if c.name == "@path":
            return path
        if c.name == "@query":
            return search or "?"
        if c.name == "@request-target":
            return f"{path}{search}"
        if c.name == "@query-param":
            name = c.params.get("name")
            found = (
                next((v for k, v in parse_qsl(u.query, keep_blank_values=True) if k == name), None)
                if isinstance(name, str)
                else None
            )
            if found is None:
                raise _Missing(c.raw)
            return quote(found, safe="-_.!~*'()")
        raise _Unsupported(c.raw)
    key = c.params.get("key")
    headers: dict[str, str] = msg["headers"]
    if key is not None:
        if c.name == "signature-agent" and msg.get("agentMembers") is not None:
            members: dict[str, str] | None = msg["agentMembers"]
        elif c.name in headers:
            members = split_dictionary(headers[c.name])
        else:
            members = None
        member = members.get(key) if isinstance(key, str) and members is not None else None
        if member is None:
            raise _Missing(c.raw)
        return _trim(member)
    value = headers.get(c.name)
    if value is None:
        raise _Missing(c.raw)
    return _FOLD.sub(" ", _trim(value))


def signature_base(components: Sequence[Component], params_as_written: str, msg: dict[str, Any]) -> str:
    """RFC 9421 2.5: one line per covered component, then the parameters as written (a request)."""
    lines = []
    for c in components:
        if c.params.get("req") is True:
            raise _Missing(c.raw)  # a request has no request of its own
        lines.append(f"{c.raw}: {_component_value(c, msg)}")
    lines.append(f'"@signature-params": {params_as_written}')
    return "\n".join(lines)


def _num(v: Any) -> int | float | None:
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _find_key(keys: Sequence[Mapping[str, Any]], keyid: str, notes: list[str]) -> tuple[Mapping[str, Any], str, str] | None:
    for key in keys:
        t = key["thumbprint"] if key.get("thumbprint") is not None else jwk_thumbprint(key)
        if t and t == keyid:
            return key, t, "thumbprint"
    for key in keys:
        t = key["thumbprint"] if key.get("thumbprint") is not None else jwk_thumbprint(key)
        if t and isinstance(key.get("kid"), str) and key["kid"] == keyid:
            notes.append("keyid is the kid label of the key, not its thumbprint")
            return key, t, "kid"
    return None


def directory_of(value: str, notes: list[str] | None = None) -> dict[str, str] | None:
    """Where a Signature-Agent value points: the key set's URL, its host and what it speaks for."""
    notes = notes if notes is not None else []
    try:
        u = _parse_url(value)
    except ValueError:
        return None
    if u.scheme.lower() != "https" or u.username is not None or u.password is not None or not u.hostname:
        return None
    host = _host_of(u)
    path, query = u.path or "/", u.query
    if path == "/" and not query:
        notes.append("Signature-Agent names an origin, read as its well-known directory")
        path = KEY_DIRECTORY_PATH
    return {
        "directoryUrl": f"https://{host}{path}{'?' + query if query else ''}",
        "host": (u.hostname or "").lower(),
        "speaksFor": "domain" if path == KEY_DIRECTORY_PATH else "url",
    }


class _Refusal(Exception):
    def __init__(self, outcome: str, reason: str) -> None:
        super().__init__(reason)
        self.outcome = outcome
        self.reason = _REASONS[reason]


def _invalid(reason: str) -> _Refusal:
    return _Refusal(INVALID, reason)


def _unverified(reason: str) -> _Refusal:
    return _Refusal(UNVERIFIED, reason)


def _blank(label: str, outcome: str, reason: str | None) -> dict[str, Any]:
    return {
        "label": label,
        "outcome": outcome,
        "reason": reason,
        "signatureAgent": None,
        "keyid": None,
        "key": None,
        "algorithm": None,
        "covered": [],
        "created": None,
        "expires": None,
        "lifetimeSeconds": None,
        "acceptedUntil": None,
        "nonce": "absent",
        "replay": "not_excluded",
        "notes": [],
    }


KeySetFor = Callable[[str], "Sequence[Mapping[str, Any]] | None"]


def verify_request_signatures(
    method: str,
    url: str,
    headers: HeaderBag,
    key_set_for: KeySetFor,
    *,
    now: float | None = None,
    allow_test_keys: bool = False,
) -> list[dict[str, Any]]:
    """Every Web Bot Auth signature on a request, one record each (D09).

    ``key_set_for(url)`` gives the keys held for exactly that URL, or None.
    """
    now_s = now if now is not None else math.floor(time.time())
    skew = _S["clockSkewSeconds"]
    max_lifetime = _S["maxLifetimeSeconds"]
    h = normalize_headers(headers)
    records: list[dict[str, Any]] = []
    try:
        inputs = split_dictionary(h.get("signature-input", ""))
        signatures = split_dictionary(h.get("signature", ""))
    except FieldError:
        return [_blank("", INVALID, _REASONS["malformed"])] if "signature-input" in h else []

    ours = re.compile(r'tag\s*=\s*"' + re.escape(WEB_BOT_AUTH_TAG) + '"')
    for label, member in inputs.items():
        notes: list[str] = []
        record = _blank(label, INVALID, None)
        record["notes"] = notes
        try:
            components, params = parse_signature_input(member)
        except FieldError:
            if ours.search(member):
                record["reason"] = _REASONS["malformed"]
                records.append(record)
            continue
        if params.get("tag") != WEB_BOT_AUTH_TAG:
            continue  # another profile's signature is not ours to judge
        records.append(record)
        record["covered"] = [c.raw for c in components]
        created, expires = _num(params.get("created")), _num(params.get("expires"))
        record["created"], record["expires"] = created, expires
        record["nonce"] = "present" if "nonce" in params else "absent"
        if created is not None and expires is not None:
            record["lifetimeSeconds"] = expires - created
            record["acceptedUntil"] = min(expires, created + max_lifetime)
        keyid = params.get("keyid")
        record["keyid"] = keyid if isinstance(keyid, str) else None
        try:
            sig_raw = signatures.get(label)
            if sig_raw is None:
                raise _invalid("no_signature_for_label")
            sig_bytes = parse_bytes(sig_raw)
            if not sig_bytes:
                raise _invalid("malformed")
            if created is None:
                raise _invalid("missing_created")
            if expires is None:
                raise _invalid("missing_expires")

            def plain(name: str) -> bool:
                return any(c.name == name and not c.params for c in components)

            if not plain("@authority") and not plain("@target-uri"):
                raise _invalid("authority_not_covered")

            agent_header = h.get("signature-agent")
            covering = next((c for c in components if c.name == "signature-agent"), None)
            if covering is None:
                raise _invalid("signature_agent_not_covered")
            if agent_header is None or _trim(agent_header) == "":
                raise _invalid("no_signature_agent")
            form = "string" if _trim(agent_header).startswith('"') else "dictionary"
            try:
                members = {label: _trim(agent_header)} if form == "string" else split_dictionary(agent_header)
            except FieldError:
                raise _invalid("malformed") from None
            covered_key = covering.params.get("key")
            member_key = covered_key if isinstance(covered_key, str) else label
            if form == "dictionary" and covered_key is None:
                notes.append("the whole Signature-Agent field is covered, not one member")
            if form == "string" and covered_key is not None:
                notes.append("the string form of Signature-Agent covered as a member")
            member_raw = members.get(member_key)
            # A member that is not a plain string (it carries parameters) is ignored (draft 5.2.1).
            agent_value = None if member_raw is None else parse_string(member_raw)
            if agent_value is None:
                raise _invalid("no_signature_agent")
            where = directory_of(agent_value, notes)
            if where is None:
                raise _invalid("signature_agent_not_https")
            record["signatureAgent"] = {"value": agent_value, "form": form, **where}

            if record["keyid"] is None:
                raise _invalid("malformed")
            keys = key_set_for(where["directoryUrl"])
            if keys is None:
                raise _unverified("key_set_unknown")
            found = _find_key(keys, record["keyid"], notes)
            if found is None:
                raise _unverified("keyid_not_in_key_set")
            key, thumbprint, matched_by = found
            record["key"] = {
                "thumbprint": thumbprint,
                "matchedBy": matched_by,
                "kty": key.get("kty"),
                "crv": key["crv"] if isinstance(key.get("crv"), str) else None,
            }
            if thumbprint in TEST_KEY_THUMBPRINTS and not allow_test_keys:
                raise _invalid("test_key")
            alg = params.get("alg")
            algorithm = algorithm_for(key, alg if isinstance(alg, str) else None)
            if algorithm == "unsupported":
                raise _invalid("unsupported_algorithm")
            if algorithm == "mismatch":
                raise _invalid("algorithm_mismatch")
            record["algorithm"] = algorithm

            try:
                base = signature_base(
                    components,
                    _trim(member),
                    {"method": method, "url": url, "headers": h, "agentMembers": members},
                )
            except _Unsupported:
                raise _invalid("unsupported_component") from None
            except (_Missing, FieldError):
                raise _invalid("covered_component_missing") from None
            except Exception:
                raise _invalid("malformed") from None
            if not verify_with(key, algorithm, base.encode("utf-8"), sig_bytes):
                raise _invalid("signature_mismatch")

            # Time last, so a good signature out of its window says so (D09).
            if created > now_s + skew:
                raise _invalid("created_in_future")
            if expires < now_s - skew:
                raise _invalid("expired")
            if created + max_lifetime < now_s - skew:
                raise _invalid("past_accepted_lifetime")
            record["outcome"] = VERIFIED
            record["reason"] = None
        except _Refusal as refusal:
            record["outcome"] = refusal.outcome
            record["reason"] = refusal.reason
    return records


# --- the SDK's reading (plan 07 E3) -----------------------------------------------------


def read_signatures(
    method: str,
    target: str,
    headers: HeaderBag,
    copy: Mapping[str, Any] | None,
    *,
    host_header: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """The signatures on a request, verified against the copy's key sets: those verified, and how many
    were not. The URL is rebuilt as the client used it: ``https``, the host it named (``host_header``
    when the customer declares one, else ``Host``) and the path with its query. With no copy no keys
    are held, so nothing verifies. Never raises."""
    none: dict[str, Any] = {"verified": [], "notVerified": 0}
    try:
        h = normalize_headers(headers)
        if "signature-input" not in h:
            return none
        host_value = h.get((host_header or "host").lower())
        host = _trim(host_value.split(",")[0]) if host_value else ""
        if not host:
            return none
        sets = {k["url"]: k["keys"] for k in (copy or {}).get("keySets", [])}
        path = target if target.startswith("/") else f"/{target}"
        records = verify_request_signatures(
            (method or "GET").upper(), f"https://{host}{path}", headers, sets.get, now=now
        )
        verified = []
        not_verified = 0
        for r in records:
            if r["outcome"] == VERIFIED and r["signatureAgent"] and r["key"]:
                verified.append(
                    {
                        "label": r["label"],
                        "directoryUrl": r["signatureAgent"]["directoryUrl"],
                        "thumbprint": r["key"]["thumbprint"],
                        "acceptedUntil": r["acceptedUntil"],
                    }
                )
            else:
                not_verified += 1
        return {"verified": verified, "notVerified": not_verified}
    except Exception:
        return none
