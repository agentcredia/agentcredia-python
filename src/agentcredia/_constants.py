"""The contract's names and values, read from ``_contract.json``.

That file is written from ``packages/contract`` (``pnpm --filter
@agentcredia/contract python:constants``) and the contract's own suite fails
when it is not current, so no name, code or limit is typed here by hand
(plan 07 G4; S11).

A pattern the contract anchors with ``^`` and ``$`` is read as a whole-string
match: JavaScript's ``$`` never matches before a final newline, and Python's
does, so ``fullmatch`` is the faithful reading. Every pattern is ASCII: in
JavaScript ``\\d`` is 0 to 9 only.
"""

from __future__ import annotations

import json
import re
from importlib import resources
from typing import Any

C: dict[str, Any] = json.loads(
    resources.files(__package__).joinpath("_contract.json").read_text(encoding="utf-8")
)


class Pattern:
    """A contract pattern: ``test`` is JavaScript's ``RegExp.test`` on a string."""

    __slots__ = ("_re", "_whole")

    def __init__(self, source: str, flags: int = 0) -> None:
        whole = source.startswith("^") and source.endswith("$") and not source.endswith("\\$")
        body = source[1:-1] if whole else source
        self._whole = whole
        self._re = re.compile(body, flags | re.ASCII)

    def test(self, value: object) -> bool:
        if not isinstance(value, str):
            return False
        if self._whole:
            return self._re.fullmatch(value) is not None
        return self._re.search(value) is not None


URLS = C["urls"]
PATHS = C["paths"]
KEYS = C["keys"]
ENVELOPE = C["envelope"]
LIMITS = ENVELOPE["limits"]
RESULT = C["result"]
POLICY = C["policy"]
POLICY_COPY = C["policyCopy"]
DECISION = C["decision"]
REVIEW = C["review"]
TOKEN = C["token"]
SESSION = C["session"]
NETWORK = C["network"]
SPECULATIVE = C["speculative"]
TEST_LINK = C["testLink"]
NAMED_HEADERS = C["namedHeaders"]
BROWSER_HEADERS = C["browserHeaders"]
NO_DECISION = C["noDecision"]
HELD_DECISION = C["heldDecision"]
CUSTOMER = C["customer"]
DECLARATION = C["declaration"]
DECISION_REPORTS = C["decisionReports"]
SIGNATURE = C["signature"]
SENDER_COUNTS = C["senderCounts"]
TAG_PATH = C["tagPath"]
VISITOR_DELETION = C["visitorDeletion"]

CONTROL = re.compile(C["controlCharacters"])
SENDER_ID = Pattern(SESSION["senderIdPattern"])
POLICY_ID = Pattern(POLICY["idPattern"])
COPY_VERSION = Pattern(POLICY_COPY["versionPattern"])
DECISION_ID = Pattern(DECISION["idPattern"])
KEY_ID = Pattern(TOKEN["keyIdPattern"])
COMPANY_ID = Pattern(TOKEN["companyIdPattern"])
AGENT_ENTRY_ID = Pattern(TOKEN["agentEntryIdPattern"])
RULE_SET_VERSION = Pattern(TOKEN["ruleSetVersionPattern"])
SOURCE_KEY_CODE = Pattern(TOKEN["sourceKeyCodePattern"])
CODE_SHAPE = Pattern(RESULT["codeShape"])
EVENT_TIME = Pattern(ENVELOPE["timePattern"])
CREDENTIAL_HEADER = Pattern(NETWORK["credentialHeaderPattern"], re.IGNORECASE)
