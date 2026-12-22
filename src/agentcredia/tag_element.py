"""The browser tag's ``<script>`` element, as HTML (plan 38 C3; D164, D417).

    from agentcredia import tag_script

    tag_script(mode="measurement")                    # from our address
    tag_script(mode="measurement", tag_path="/_ac")   # from your own site

With ``tag_path``, the same path the SDK was given, the script is loaded from
your own site and the tag sends through it: the element names the path as its
``src``, ``data-collector`` and ``data-actor``, keeps the integrity value (the
file served there is the published one, byte for byte) and drops
``crossorigin``, which a same-origin script does not need. The names and the
values are the contract's, as the Node SDK's ``tagScript`` reads them.

The string is markup: place it in the page's ``<head>`` unescaped (Jinja's
``| safe``, Django's ``mark_safe``). Every value in it is checked here against
a fixed shape, so nothing a caller passes can add markup.
"""

from __future__ import annotations

import os
from collections.abc import Mapping

from . import _constants as K
from .config import ENVIRONMENTS, AgentCrediaConfigError
from .contract import is_well_formed_key
from .tag_path import check_tag_path

_E = K.TAG_PATH["element"]
_F = K.TAG_PATH["files"]
_A = _E["attributes"]


def _one_of(value: str | None, allowed: list[str], option: str) -> None:
    if value is not None and value not in allowed:
        raise AgentCrediaConfigError(f"{option} is not one of {', '.join(repr(v) for v in allowed)}")


def tag_script(
    *,
    mode: str,
    public_key: str | None = None,
    tag_path: str | None = None,
    environment: str | None = None,
    actions: str | None = None,
    link_address: str | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """The tag's element. Raises ``AgentCrediaConfigError`` when the mode is not
    named or the key is missing or malformed, so a page never runs a tag that
    cannot start."""
    if mode not in _E["modes"]:
        raise AgentCrediaConfigError(f"tag_script needs a mode: {' or '.join(repr(m) for m in _E['modes'])}")
    variable = _E["sourceKeyEnvVar"]
    key = public_key if public_key is not None else (os.environ if env is None else env).get(variable)
    if not key:
        raise AgentCrediaConfigError(f"{variable} is not set: set it, or pass public_key to tag_script")
    if not is_well_formed_key(key, "public"):
        raise AgentCrediaConfigError(
            "public_key is not an AgentCredia source key: it should start ac_pk_ and be followed by 32 letters and digits"
        )
    if environment is not None and environment not in ENVIRONMENTS:
        raise AgentCrediaConfigError(f"environment is not one of {', '.join(ENVIRONMENTS)}")
    _one_of(actions, _E["actions"], "actions")
    _one_of(link_address, _E["linkAddresses"], "link_address")
    file = f"{_F['folder']}/{_E['release']}/{_E['script']}"
    # Checked as the SDK checks its own ``tag_path``, so the two cannot disagree on its shape.
    base = None if tag_path is None else check_tag_path(tag_path)
    attributes: list[tuple[str, str]] = [
        ("src", f"{_F['origin']}{file}" if base is None else f"{base}{file}"),
        ("integrity", _E["integrity"]),
    ]
    if base is None:
        attributes.append(("crossorigin", "anonymous"))
    attributes += [(_A["key"], key), (_A["mode"], mode)]
    if base is not None:
        attributes += [(_A["collector"], base), (_A["actor"], base)]
    if environment:
        attributes.append((_A["env"], environment))
    if actions:
        attributes.append((_A["actions"], actions))
    if link_address:
        attributes.append((_A["linkAddress"], link_address))
    return "<script async " + " ".join(f'{name}="{value}"' for name, value in attributes) + "></script>"
