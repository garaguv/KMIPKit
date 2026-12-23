"""Policies, and the keys that sign them."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator, Sequence
from contextlib import ExitStack, contextmanager
from ctypes import byref, c_void_p
from typing import ClassVar

from kmipkit import Client, Item
from kmipkit.constants import QueryFunction, Version
from kmipkit.operations import QueryRequest

from ._ffi import lib
from ._owned import Owned, c_bytes, expect, made, owned_text, whole, wipe
from ._owned import c_text as _c
from .checks import KmsReport, asked, report_of
from .errors import check


def _from_pem(function: Callable[..., int], pem: bytes | bytearray | memoryview) -> int:
    """`function` called with a C copy of `pem`, wiped once it returns."""
    array, length = c_bytes(pem)
    try:
        return made(function, array, length)
    finally:
        wipe(array)


class TrustedKey(Owned):
    """A public key that signed policies are checked with."""

    def __init__(self, pem: bytes | bytearray | memoryview) -> None:
        """The public key in `pem`."""
        super().__init__(
            _from_pem(lib().kmip_agility_trusted_key_from_pem, pem),
            "kmip_agility_trusted_key_free",
        )


class SigningKey(Owned):
    """A private key that signs policies, of any algorithm OpenSSL signs with."""

    def __init__(self, pem: bytes | bytearray | memoryview) -> None:
        """The private key in `pem`: a `bytearray` the program wipes once
        this returns leaves no copy behind (the library wipes its own)."""
        super().__init__(
            _from_pem(lib().kmip_agility_signing_key_from_pem, pem),
            "kmip_agility_signing_key_free",
        )

    def sign(self, text: str) -> str:
        """`text` with its signature as its last line."""
        out, given = c_void_p(), _c(text)
        with self._use() as handle:
            check(
                lambda error: lib().kmip_agility_signing_key_sign(handle, given, byref(out), error)
            )
        return owned_text(out)


@contextmanager
def keys_array(keys: Sequence[TrustedKey]) -> Iterator[tuple[object, int]]:
    """A C array of the pointers of `keys`, or None for none, and how many, for
    the calls made inside the `with`. `keys` is read once."""
    with ExitStack() as held:
        pointers = []
        for key in keys:
            expect(TrustedKey, key, "a key that signs policies")
            pointers.append(held.enter_context(key._use()))
        yield (c_void_p * len(pointers))(*pointers) if pointers else None, len(pointers)


class Policy(Owned):
    """A policy, read and checked (docs/agility/policy-format.md): what may
    be sent, and how each key of a recipe is made. It does not change once
    read: its `name`, `version`, `serial`, `deprecated` and `recipes` are read
    once."""

    #: What `check_answer` reads of a *Query*. From 1.3.0 on.
    CHECK_ASKS: ClassVar[tuple[QueryFunction, ...]] = (
        QueryFunction.QUERY_OPERATIONS,
        QueryFunction.QUERY_OBJECTS,
        QueryFunction.QUERY_SERVER_INFORMATION,
    )

    name: str
    #: The first 16 hexadecimal digits of the SHA-256 of the text it was
    #: read from, signature included.
    version: str
    serial: int
    deprecated: bool
    recipes: list[str]

    def __init__(self) -> None:
        raise TypeError("a Policy is made with Policy.from_yaml(), from_file()...")

    @classmethod
    def _own(cls, handle: int) -> Policy:
        self = cls.__new__(cls)
        Owned.__init__(self, handle, "kmip_agility_policy_free")
        library = lib()
        self.name = library.kmip_agility_policy_name(handle).decode("utf-8")
        self.version = library.kmip_agility_policy_version(handle).decode("utf-8")
        self.serial = int(library.kmip_agility_policy_serial(handle))
        self.deprecated = bool(library.kmip_agility_policy_deprecated(handle))
        self.recipes = [
            library.kmip_agility_policy_recipe_name(handle, index).decode("utf-8")
            for index in range(library.kmip_agility_policy_recipe_count(handle))
        ]
        return self

    @classmethod
    def from_yaml(cls, text: str) -> Policy:
        """Reads and checks the policy in `text`. `AgilityError` with
        `INVALID_POLICY`, and the line, column and key of the problem."""
        return cls._own(made(lib().kmip_agility_policy_from_yaml, _c(text)))

    @classmethod
    def from_file(cls, path: str | os.PathLike[str]) -> Policy:
        """Reads and checks the policy in the file `path`."""
        return cls._own(made(lib().kmip_agility_policy_from_file, _c(path)))

    @classmethod
    def from_signed_yaml(cls, text: str, keys: Sequence[TrustedKey]) -> Policy:
        """Reads and checks the policy in `text`, which must be signed by one
        of `keys`."""
        given = _c(text)
        with keys_array(keys) as (array, count):
            return cls._own(made(lib().kmip_agility_policy_from_signed_yaml, given, array, count))

    def check(self, client: Client) -> KmsReport:
        """Whether the server of `client` can make the key of each recipe,
        as far as can be known without making one: a *Query* is sent and
        nothing else, and the policy is not applied
        (docs/agility.md#can-the-kms-do-it). The *Query* passes the client's
        hook, as any other request. If it fails, raises the client's own
        exception, and `AgilityError` if its answer cannot be read."""
        # A copy, taken before the Query: nothing is sent for a closed policy,
        # and the client's hook may close this one without waiting for itself.
        with self._use() as handle:
            copy = Policy._copy(handle)
        with copy:
            answer = client.send_raw(QueryRequest(query_functions=self.CHECK_ASKS))
            return copy.check_answer(answer, client.version)

    def check_answer(self, answer: Item, version: Version | int) -> KmsReport:
        """The report of `check` from the answer of a server to a *Query* of
        `CHECK_ASKS` that the program sent itself, with an `AsyncPool` for
        example: nothing is sent. `answer` is its payload, as `send_raw` of a
        client or of a pool gives it, and `version` that of KMIP it was asked
        over. `AgilityError` if it cannot be read. From 1.3.0 on."""
        payload, number = answer.encode(), whole(version, "version")
        with self._use() as handle:
            return report_of(
                asked(
                    lib().kmip_agility_policy_report,
                    handle,
                    number,
                    payload,
                    len(payload),
                )
            )

    @classmethod
    def _copy(cls, lent: int) -> Policy:
        return cls._own(lib().kmip_agility_policy_clone(lent))

    def __repr__(self) -> str:
        state = ", deprecated" if self.deprecated else ""
        return f"Policy({self.name} {self.version}, serial {self.serial}{state})"
