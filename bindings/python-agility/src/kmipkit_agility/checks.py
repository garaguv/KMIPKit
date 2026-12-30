"""What a KMS can do of a policy, as the library's JSON says it
(docs/c/agility.md#whether-a-kms-can-make-the-keys)."""

from __future__ import annotations

import json
from collections.abc import Callable
from ctypes import byref, c_void_p
from dataclasses import dataclass, field
from datetime import timedelta
from enum import Enum
from typing import Any

from kmipkit.constants import Version

from ._owned import owned_text
from .errors import check


class Capability(Enum):
    """Whether a KMS can make the key of a recipe."""

    #: The verification made such a key on this product, over this version of KMIP.
    YES = "yes"
    #: The server does not say it can, that version of KMIP does not have
    #: what the recipe asks, or the verification was refused such a key.
    NO = "no"
    #: Nothing says; or an answer of a newer library that this package does not know.
    UNKNOWN = "unknown"

    @classmethod
    def _missing_(cls, value: object) -> Capability:
        del value
        return cls.UNKNOWN


class CheckState(Enum):
    """How a program answered to a check."""

    #: It checked its KMSs.
    CHECKED = "checked"
    #: It registered no connection to check.
    NO_CONNECTIONS = "no connections"
    #: It cannot read the policy, which is valid for the server (another
    #: version of the library).
    INVALID = "invalid"
    #: It does not know how to check.
    UNSUPPORTED = "unsupported"
    #: The server knows the program, and it has no connection that listens now.
    NOT_CONNECTED = "not connected"
    #: It did not answer in time, or its connection ended.
    NO_ANSWER = "no answer"
    #: It refused the question, its answer cannot be read, or it has no line
    #: in clients.yaml any more and was not asked.
    FAILED = "failed"
    #: A state of a newer library that this package does not know.
    OTHER = "other"

    @classmethod
    def _missing_(cls, value: object) -> CheckState:
        del value
        return cls.OTHER


@dataclass(frozen=True)
class RecipeCheck:
    """What a check found of the recipe `recipe`, and why."""

    recipe: str
    can: Capability
    why: str


@dataclass(frozen=True)
class MeasuredOn:
    """The version of a product whose verification a report compares with:
    the server's own may be another."""

    product: str
    version: str


@dataclass(frozen=True)
class KmsReport:
    """What a KMS can do of what a policy asks: what the server says it is
    (None for what it does not say), the `version` of KMIP of the
    connection, what its recipes were compared with (`measured`: None if the
    product is not recognised, or was not verified over this version of
    KMIP), and the `recipes`, in the policy's order. `json` is the library's
    JSON of it, as it was read (from 1.6.0 on)."""

    vendor_identification: str | None
    server_name: str | None
    product_name: str | None
    server_version: str | None
    version: Version
    measured: MeasuredOn | None
    recipes: list[RecipeCheck]
    #: Not compared nor shown: it says the same as the others again.
    json: str | None = field(default=None, compare=False, repr=False)


@dataclass(frozen=True)
class KmsCheck:
    """One connection registered with `Store.check_with`, checked: its
    `report` or, if it is None, the `error`: why the KMS could not be asked."""

    name: str
    report: KmsReport | None
    error: str | None


@dataclass(frozen=True)
class CheckOutcome:
    """What a program answered to a check, or why there is no answer: with
    `CheckState.CHECKED` its `connections`, each apart; with `INVALID` and
    `FAILED`, `why`."""

    state: CheckState
    connections: list[KmsCheck]
    why: str | None


@dataclass(frozen=True)
class CheckAnswer:
    """What one program answered to `CentralServer.check`: the Common Name
    of its certificate (`cn`), the number of its `connection` as in the
    server's status (None if it is not connected), and its `outcome`.
    `has_trouble`: it did not answer, or one of its KMSs could not be asked
    or cannot make the key of a recipe. A recipe not known, or a program
    without connections to check, is not trouble. `json` is the library's JSON
    of it, as it was read (from 1.6.0 on)."""

    cn: str
    connection: int | None
    outcome: CheckOutcome
    has_trouble: bool
    #: Not compared nor shown: it says the same as the others again.
    json: str | None = field(default=None, compare=False, repr=False)


def written(value: dict[str, Any]) -> str:
    """A part of the library's JSON, as the library writes it."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def report_of(value: dict[str, Any]) -> KmsReport:
    """The report the library's JSON says."""
    major, minor = value["kmip"].split(".")
    measured = value["measured"]
    return KmsReport(
        value["vendor"],
        value["server"],
        value["product"],
        value["server_version"],
        Version(int(major) << 8 | int(minor)),
        None if measured is None else MeasuredOn(measured["product"], measured["version"]),
        [
            RecipeCheck(recipe["recipe"], Capability(recipe["can"]), recipe["why"])
            for recipe in value["recipes"]
        ],
        # In the answer of a program it has the name of its connection too.
        written({key: said for key, said in value.items() if key != "name"}),
    )


def _outcome(value: dict[str, Any]) -> CheckOutcome:
    connections = [
        KmsCheck(kms["name"], None, kms["error"])
        if "error" in kms
        else KmsCheck(kms["name"], report_of(kms), None)
        for kms in value.get("connections", [])
    ]
    return CheckOutcome(CheckState(value["state"]), connections, value.get("why"))


def answers_of(value: list[dict[str, Any]]) -> list[CheckAnswer]:
    """The answers the library's JSON says."""
    return [
        CheckAnswer(
            answer["cn"],
            answer["connection"],
            _outcome(answer["outcome"]),
            answer["trouble"],
            written(answer),
        )
        for answer in value
    ]


def asked(function: Callable[..., int], *arguments: Any) -> Any:
    """Calls `function(*arguments, &json, &error)`: the JSON it gave, read."""
    out = c_void_p()
    check(lambda error: function(*arguments, byref(out), error))
    return json.loads(owned_text(out))


def wait_ms(wait: timedelta) -> int:
    """Milliseconds to wait for answers; a negative wait is a `ValueError`,
    and less than a millisecond is one."""
    if wait < timedelta(0):
        raise ValueError(f"wait is negative: {wait}")
    return max(1, wait // timedelta(milliseconds=1)) if wait else 0
