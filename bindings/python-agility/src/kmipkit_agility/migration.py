"""What re-encryption and the two signatures take and give (decision 0040),
and the same in C."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import addressof, pointer, sizeof, string_at
from dataclasses import dataclass, field
from typing import Any

from kmipkit import Id, Item
from kmipkit.constants import IdKind
from kmipkit.operations import EncryptResponse

from . import _ffi
from ._owned import bare, c_bytes, c_text, flag, named, read_item, wipe

THROUGH_THE_CLIENT, ONE_IS_ENOUGH, ACCEPT_DENIED, WITHOUT_PRIVATE_KEY = 1, 2, 4, 8


@dataclass(frozen=True)
class Encrypted:
    """Data a key encrypted, and all that *Decrypt* needs: what a program
    keeps, whole. `unique_identifier` is the key's, and not its name, which
    will lead to another; `cryptographic_parameters`, those it was encrypted
    with, None for the key's own; `reference`, whether the identifier is a
    *Reference* of KMIP 3.0: keep it with the rest (from 1.4.0 on)."""

    unique_identifier: str
    data: bytes = field(repr=False)
    iv_counter_nonce: bytes | None = None
    authenticated_encryption_tag: bytes | None = None
    authenticated_encryption_additional_data: bytes | None = None
    cryptographic_parameters: Item | None = None
    reference: bool = False

    @classmethod
    def of(
        cls,
        answer: EncryptResponse,
        *,
        authenticated_encryption_additional_data: bytes | None = None,
        cryptographic_parameters: Item | None = None,
    ) -> Encrypted:
        """What *Encrypt* answered, with what an answer does not have.
        `ValueError` if it has no data, or does not name the key with the
        identifier the server assigned or a *Reference* of KMIP 3.0 to it: a
        *Name* will lead to another key."""
        named_by = answer.unique_identifier
        key = bare(named_by)
        reference = isinstance(named_by, Id) and named_by.kind == IdKind.REFERENCE
        if answer.data is None or not key or not (reference or isinstance(named_by, str)):
            raise ValueError("the answer of Encrypt has no data, or does not name the key")
        return cls(
            key,
            answer.data,
            answer.iv_counter_nonce,
            answer.authenticated_encryption_tag,
            authenticated_encryption_additional_data,
            cryptographic_parameters,
            reference,
        )


@dataclass(frozen=True)
class SignWith:
    """One of the two keys of a `Guard.sign_dual`: the one in use named
    `name`, of a `recipe` that makes a pair, and the *Cryptographic
    Parameters* to sign with, None for the key's own."""

    recipe: str
    name: str
    cryptographic_parameters: Item | None = None


@dataclass(frozen=True)
class KeySignature:
    """A `signature`, and what verifies it: the identifier of the
    `public_key` of the one that signed, and the *Cryptographic Parameters* it
    was made with, None for the key's own. If these come with the data, trust
    them as little as the identifier: somebody else may choose a weak hash.
    `reference` is whether that identifier is a *Reference* of KMIP 3.0 (from
    1.4.0 on)."""

    public_key: str
    signature: bytes
    cryptographic_parameters: Item | None = None
    reference: bool = False


@contextmanager
def keeping() -> Iterator[list[Any]]:
    """Where the copies for a call are kept, and wiped after it: the parameters
    may hold key material."""
    keep: list[Any] = []
    try:
        yield keep
    finally:
        for array in keep:
            wipe(array)


def lent(value: bytes | None, keep: list[Any]) -> _ffi.Bytes:
    """`value` for a call, for as long as `keep` lives."""
    if value is None:
        return _ffi.Bytes()
    array, length = c_bytes(value)
    keep.append(array)
    return _ffi.Bytes(addressof(array), length)


def parameters(value: Item | None, keep: list[Any]) -> _ffi.Bytes:
    """*Cryptographic Parameters* for a call."""
    return lent(None if value is None else value.encode(), keep)


def _key(text: str, reference: bool, what: str) -> tuple[bytes | None, int]:
    """The identifier of a key for the library, and its kind."""
    return named(Id.reference(text) if flag(reference, "reference") else text, what)


def encrypted_to_c(value: Encrypted, keep: list[Any]) -> Any:
    key, kind = _key(value.unique_identifier, value.reference, "unique_identifier")
    return pointer(
        _ffi.Encrypted(
            sizeof(_ffi.Encrypted),
            key,
            lent(value.data, keep),
            lent(value.iv_counter_nonce, keep),
            lent(value.authenticated_encryption_tag, keep),
            lent(value.authenticated_encryption_additional_data, keep),
            parameters(value.cryptographic_parameters, keep),
            kind,
        )
    )


def sign_with_to_c(value: SignWith, keep: list[Any]) -> Any:
    its = parameters(value.cryptographic_parameters, keep)
    return pointer(
        _ffi.SignWith(sizeof(_ffi.SignWith), c_text(value.recipe), c_text(value.name), its)
    )


def signature_to_c(value: KeySignature, keep: list[Any]) -> Any:
    key, kind = _key(value.public_key, value.reference, "public_key")
    return pointer(
        _ffi.Signature(
            sizeof(_ffi.Signature),
            key,
            lent(value.signature, keep),
            parameters(value.cryptographic_parameters, keep),
            kind,
        )
    )


def _bytes(value: _ffi.Bytes) -> bytes | None:
    return string_at(value.data, value.len) if value.data else None


def _item(value: _ffi.Bytes) -> Item | None:
    return read_item(value.data, value.len) if value.data else None


def _is_reference(value: Any, kind: str) -> bool:
    """Whether the field `kind` of the structure `value` says so, if its size
    reaches it: an older library's does not."""
    known = value.size > getattr(type(value), kind).offset
    return known and bool(getattr(value, kind) == IdKind.REFERENCE)


def encrypted_of(pointer_to: Any) -> Encrypted | None:
    """A copy of what a step has, or None."""
    if not pointer_to:
        return None
    value = pointer_to.contents
    return Encrypted(
        value.unique_identifier.decode("utf-8"),
        _bytes(value.data) or b"",
        _bytes(value.iv_counter_nonce),
        _bytes(value.authenticated_encryption_tag),
        _bytes(value.authenticated_encryption_additional_data),
        _item(value.cryptographic_parameters),
        _is_reference(value, "identifier_kind"),
    )


def signature_of(pointer_to: Any) -> KeySignature:
    """A copy of one of the signatures of a step."""
    value = pointer_to.contents
    return KeySignature(
        value.public_key.decode("utf-8"),
        _bytes(value.signature) or b"",
        _item(value.cryptographic_parameters),
        _is_reference(value, "public_key_kind"),
    )
