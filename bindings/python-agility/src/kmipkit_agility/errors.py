"""What goes wrong in a call of kmipkit-agility."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from ctypes import byref, c_void_p
from dataclasses import dataclass
from enum import Enum
from itertools import count

from kmipkit import Id

from ._ffi import identifier, kind_of, lib

#: A server profile that does not exist, or a setting that cannot be used.
CONFIGURATION = 1
#: A request that cannot be made in the KMIP version asked for, such as a
#: recipe's attribute that version does not have.
INVALID_REQUEST = 5
#: The guard refused: no policy in force has the recipe, or its policy is deprecated.
REFUSED = 14
#: An argument that cannot be used.
INVALID_ARGUMENT = 100
#: What the library, or this package, did not expect, such as an answer of
#: a newer library.
INTERNAL = 101
#: A policy that cannot be read or is not valid; a signed policy whose
#: signature is missing, of a key not trusted, or wrong.
INVALID_POLICY = 120
#: A file that cannot be read.
IO = 121
#: A key that cannot be read, or a signature that cannot be made.
SIGNATURE = 122
#: A store's source could not give its policies the first time.
UNAVAILABLE = 123
#: `deprecate` or `restore` could not write the new version; or
#: `check_with_server` has no answers.
FAILED = 124
#: No *Active* key has the name; if a *Pre-Active* one has, the message has
#: its identifier.
NOT_FOUND = 125
#: More than one *Active* key has the name.
SEVERAL = 126
#: The key is not what the recipe says, or its mark names another recipe.
NOT_AS_RECIPE = 127
#: The server did not say something that has to be known, or says what cannot be.
NOT_KNOWN = 128
#: The new key could not protect data, for the dates it takes from the old one.
EXPIRED = 129
#: Inside the package: the failure of a request it told the library ends the task.
SENDING = 130
#: There are keys of a migration that did not end: `AgilityError.unfinished`
#: says which.
UNFINISHED = 131
#: The server does not re-encrypt without giving the plaintext to the program,
#: which did not allow it (`through_the_client`).
PLAINTEXT_NEEDED = 132
#: What the server encrypted again is not the data, or cannot be decrypted:
#: keep the old data.
WRONG_DATA = 133
#: The two signatures are not what was asked for: `AgilityError.checks` says
#: what each is.
NOT_VERIFIED = 134


@dataclass(frozen=True)
class Unfinished:
    """The keys of a migration `Guard.migrate` does not go on with: the one
    `named`, *Active* (None if no key has the name); those `replaced`, which
    **have the data and are not to be destroyed** (empty if they are not
    known); and the new ones, `waiting` for the name. Each is as the server
    wrote it: an `Id.reference` if as a *Reference* of KMIP 3.0."""

    named: str | Id | None
    replaced: list[str | Id]
    waiting: list[str | Id]


class SignatureState(Enum):
    """What a signature is. Only `VALID` is good."""

    #: The server says it is valid.
    VALID = 1
    #: The server says it is not.
    INVALID = 2
    #: The policies refuse its key or its parameters; the server was not asked.
    DENIED = 3
    #: Not known: the server did not say, no policy is in force, a key of the
    #: pair is *Compromised*; or an answer of a newer library that this
    #: package does not know.
    UNKNOWN = 4

    @classmethod
    def _missing_(cls, value: object) -> SignatureState:
        del value
        return cls.UNKNOWN


@dataclass(frozen=True)
class SignatureCheck:
    """What `Guard.verify_dual` found of one signature: its `state` and, if
    it is denied or unknown, `why`."""

    state: SignatureState
    why: str = ""


class AgilityError(Exception):
    """What went wrong: its `status` (one of the constants of this module,
    or another of the core's), and for a policy that cannot be read, where in
    its text: `line` and `column` (from 1; 0 if none) and `key`
    (`rules[2].allow`, or ""). With `UNFINISHED`, the keys are in
    `unfinished`; with `NOT_VERIFIED`, what each signature is in `checks`,
    None if they were not looked at (one key or one signature twice, or two
    keys of the same algorithm and length)."""

    unfinished: Unfinished | None = None
    checks: tuple[SignatureCheck, SignatureCheck] | None = None

    def __init__(self, status: int, message: str, line: int = 0, column: int = 0, key: str = ""):
        super().__init__(message)
        self.status = status
        self.line = line
        self.column = column
        self.key = key


def _text(value: bytes | None) -> str:
    return "" if value is None else value.decode("utf-8", "replace")


def check(call: Callable[[c_void_p], int]) -> None:
    """Calls `call` with a pointer to an error, and raises `AgilityError` if
    the status it returns is not 0."""
    error = c_void_p()
    status = call(byref(error))  # type: ignore[arg-type]
    if status == 0:
        return
    if not error.value:
        raise AgilityError(status, f"kmipkit-agility: status {status}")
    try:
        failure = AgilityError(
            status,
            _text(lib().kmip_agility_error_message(error)),
            int(lib().kmip_agility_error_line(error)),
            int(lib().kmip_agility_error_column(error)),
            _text(lib().kmip_agility_error_key(error)),
        )
        if status == UNFINISHED:
            failure.unfinished = _unfinished(error)
        numbers = [lib().kmip_agility_error_check(error, index) for index in range(2)]
        if any(numbers):
            whys = [lib().kmip_agility_error_check_why(error, index) for index in range(2)]
            failure.checks = checks_of(numbers, whys)
        raise failure
    finally:
        lib().kmip_agility_error_free(error)


def _unfinished(error: c_void_p) -> Unfinished:
    def keys(function: str) -> list[str | Id]:
        at: Callable[[c_void_p, int], bytes | None] = getattr(lib(), function)
        found = (at(error, index) for index in count())
        return [
            identifier(_text(key), kind_of(function + "_kind", error, index))
            for index, key in enumerate(iter(lambda: next(found), None))
        ]

    named = lib().kmip_agility_error_named(error)
    return Unfinished(
        None
        if named is None
        else identifier(_text(named), kind_of("kmip_agility_error_named_kind", error)),
        keys("kmip_agility_error_replaced"),
        keys("kmip_agility_error_waiting"),
    )


def checks_of(
    numbers: Sequence[int], whys: Sequence[bytes | None]
) -> tuple[SignatureCheck, SignatureCheck]:
    """What the library says of each signature: any number this package does
    not know, also that of one nobody looked at, is `UNKNOWN`."""
    one, other = (
        SignatureCheck(SignatureState(number), _text(why))
        for number, why in zip(numbers, whys, strict=True)
    )
    return one, other
