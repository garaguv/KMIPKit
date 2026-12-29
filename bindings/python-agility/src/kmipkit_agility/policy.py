"""Policies, and the keys that sign them."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator, Sequence
from contextlib import ExitStack, contextmanager
from ctypes import byref, c_uint64, c_void_p, sizeof
from dataclasses import dataclass
from datetime import timedelta
from typing import TYPE_CHECKING, ClassVar

from kmipkit import Attributes, Client, Item
from kmipkit.constants import QueryFunction, Version
from kmipkit.operations import CreateKeyPairRequest, CreateRequest, QueryRequest

from . import _ffi
from ._ffi import lib
from ._owned import Owned, c_bytes, expect, made, owned_text, read_item, whole, wipe
from ._owned import c_text as _c
from .checks import KmsReport, asked, report_of
from .errors import INTERNAL, INVALID_POLICY, AgilityError, check

if TYPE_CHECKING:
    from kmipkit.aio import AsyncPool


def read_key_request(made_request: _ffi.KeyRequest) -> CreateRequest | CreateKeyPairRequest:
    """The request the library wrote in `made_request`."""
    attributes = _attributes(made_request.attributes, made_request.attributes_len)
    if _is_key(made_request.kind):
        return CreateRequest(object_type=made_request.object_type, attributes=attributes)
    return CreateKeyPairRequest(
        common_attributes=attributes,
        private_key_attributes=_attributes(
            made_request.private_key_attributes, made_request.private_key_attributes_len
        ),
        public_key_attributes=_attributes(
            made_request.public_key_attributes, made_request.public_key_attributes_len
        ),
    )


def _is_key(kind: int) -> bool:
    """Whether a key request of `kind` is of a key (1), not of a pair (2);
    any other is an error."""
    if kind not in (1, 2):
        raise AgilityError(
            INTERNAL, f"kmipkit-agility: a kind of key request this package does not know ({kind})"
        )
    return kind == 1


def _attributes(data: int | None, length: int) -> Attributes | None:
    if not data or not length:
        return None
    return Attributes(*read_item(data, length))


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
        """`text` with its signature as its last line. A key that signs a
        digest signs the SHA-256."""
        out, given = c_void_p(), _c(text)
        with self._use() as handle:
            check(
                lambda error: lib().kmip_agility_signing_key_sign(handle, given, byref(out), error)
            )
        return owned_text(out)

    def sign_with(self, text: str, digest: str | None) -> str:
        """As `sign`, with the digest named `digest`: `"sha256"`, `"sha384"`,
        `"sha512"`, `"sha3-256"`, `"sha3-384"`, `"sha3-512"` or `"sm3"`; None
        for a key that signs the text itself (Ed25519, ML-DSA). `AgilityError`
        with `SIGNATURE` for any other, or if the key does not sign that way.
        From 1.4.0 on."""
        out, given = c_void_p(), _c(text)
        named = None if digest is None else _c(digest)
        with self._use() as handle:
            check(
                lambda error: lib().kmip_agility_signing_key_sign_with(
                    handle, given, named, byref(out), error
                )
            )
        return owned_text(out)


def signers(keys: Sequence[TrustedKey] | None) -> Sequence[TrustedKey]:
    """The keys that sign policies, none if they are not given (None). An empty
    list of them is a `ValueError`: it would ask for no signature."""
    if keys is None:
        return ()
    given = tuple(keys)
    if not given:
        raise ValueError(
            "the list of the keys that sign policies is empty: "
            "None, and not an empty list, asks for no signature"
        )
    return given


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


@dataclass(frozen=True)
class Recipe:
    """What a recipe of a policy says (`Policy.recipe`). From 1.4.0 on."""

    name: str
    #: What it makes and the attributes it sets, as the request that makes it:
    #: a *Create*, or a *Create Key Pair* for a pair. As written: it has no name
    #: nor the mark of the policies, which `Guard.key_request` adds.
    makes: CreateRequest | CreateKeyPairRequest
    #: Its `rotate_every`: how old a key may be before `Guard.rotate_if_due`
    #: rotates it; None if it is never due.
    rotate_every: timedelta | None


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

    def recipe(self, name: str) -> Recipe | None:
        """What its recipe `name` says; None if it does not have it. From 1.4.0
        on."""
        made_request, seconds = _ffi.KeyRequest(size=sizeof(_ffi.KeyRequest)), c_uint64()
        given = _c(name)
        with self._use() as handle:
            # After what fails for any name: a closed policy does not say it has none.
            if name not in self.recipes:
                return None
            check(
                lambda error: lib().kmip_agility_policy_recipe(
                    handle, given, byref(made_request), byref(seconds), error
                )
            )
        try:
            # Of more than 999 999 999 days: not said as a shorter one.
            if seconds.value > timedelta.max // timedelta(seconds=1):
                raise AgilityError(
                    INVALID_POLICY,
                    f"kmipkit-agility: the rotate_every of the recipe {name!r} "
                    f"({seconds.value} seconds) does not fit in a timedelta",
                )
            every = timedelta(seconds=seconds.value) if seconds.value else None
            return Recipe(name, read_key_request(made_request), every)
        finally:
            lib().kmip_agility_key_request_free(byref(made_request))

    def under(self, floor: Policy) -> Policy:
        """This policy limited by `floor`: the floor's rules come first and are
        always applied, with `floor/` before their names, then this policy's
        own. The floor's recipes are not used, and of a deprecated policy only
        the floor is left. `AgilityError` with `INVALID_POLICY` if a recipe of
        this policy breaks a rule of the floor. From 1.4.0 on."""
        expect(Policy, floor, "the floor")
        with self._use() as handle, floor._use() as limit:
            return self._own(made(lib().kmip_agility_policy_under, handle, limit))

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

    async def check_async(self, pool: AsyncPool) -> KmsReport:
        """`check` over the connections of `pool`, without blocking the event
        loop. From 1.4.0 on."""
        with self._use() as handle:
            copy = Policy._copy(handle)
        with copy:
            answer = await pool.send_raw(QueryRequest(query_functions=self.CHECK_ASKS))
            return copy.check_answer(answer, pool.version)

    def check_answer(self, answer: Item, version: Version | int) -> KmsReport:
        """The report of `check` from the answer of a server to a *Query* of
        `CHECK_ASKS` that the program sent itself: nothing is sent. `answer` is
        its payload, as `send_raw` of a client or of a pool gives it, and
        `version` that of KMIP it was asked over. `AgilityError` if it cannot be
        read. From 1.3.0 on."""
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
