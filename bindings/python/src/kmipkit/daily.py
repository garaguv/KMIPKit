"""What the calls that programs use most give: `Client.encrypt_aes_gcm`,
`Client.find_by_name` and `Client.post_quantum_readiness`, and those of
`AsyncPool`. From 2.0.0 on.
"""

from __future__ import annotations

from collections.abc import Callable
from ctypes import byref, c_bool, c_int32, c_void_p
from dataclasses import dataclass, field, replace
from typing import Any

from . import _convert, _library, _shortcuts, parameters
from ._core import Bytes, Call, Id
from ._values import buffer
from .attributes import Attributes
from .constants import KeyFormatType, StorageStatusMask, Tag, UnreadableAttributes
from .errors import check
from .item import Item, _new_buffer, _take_buffer
from .operations import (
    DecryptRequest,
    DecryptResponse,
    EncryptRequest,
    EncryptResponse,
    GetAttributesRequest,
    GetAttributesResponse,
    GetRequest,
    GetResponse,
    LocateRequest,
    LocateResponse,
)
from .structures import CryptographicParameters

__all__ = ["EncryptedData", "Found", "PostQuantumReadiness", "Protection"]


@dataclass(frozen=True)
class EncryptedData:
    """What `Client.encrypt_aes_gcm` and `Client.encrypt_chacha20_poly1305` give: the
    encrypted data and all that decrypting it needs, but the additional data if there
    was any, and which of the two calls it was. None of it is a secret. To keep it, a
    program stores the four fields as it likes, and makes it again from them.

    For files, for data of any size and for what another program has to open, there is
    `Envelope`, which has a format of its own.

    Attributes:
        key: The key it was encrypted with.
        iv: The nonce that the server made, of 12 bytes.
        data: The encrypted data, as long as the data was.
        tag: The authentication tag, of 16 bytes.
    """

    key: str | Id
    iv: bytes
    data: bytes = field(repr=False)
    tag: bytes


@dataclass(frozen=True)
class Found:
    """What `Client.find_by_name` found: nothing (`all` is empty), one object (`one`), or
    several, among which the program chooses.

    Attributes:
        one: The object, only if exactly one has the name. None is not that there is none:
            that is an empty `all`.
        all: Every object that the server gave. A server may have more than it gives, and
            then `one` is None too.
    """

    one: str | Id | None
    all: tuple[str | Id, ...]


@dataclass(frozen=True)
class PostQuantumReadiness:
    """Whether a server is ready for post-quantum cryptography, as far as it says so
    (`Client.post_quantum_readiness`). None is that it is not known. `str()` is the
    explanation.

    Attributes:
        ready: All of the three that follow: False if one is not, and None if one is not
            known and none is False.
        connection: Whether this connection agreed on its keys with a post-quantum group:
            what goes through it now is safe from who records it to open it later.
        server: Whether the server says that it is quantum safe: its *Quantum Safe
            Capability*, or the profile *Quantum Safe Server*.
        encapsulation: Whether it can agree on a secret with ML-KEM and the like:
            *Encapsulate* and *Decapsulate*. It is not known in KMIP 2.0 and 2.1, which do
            not have them: the server may, in 3.0.
        explanation: The same in plain words, for people.
    """

    ready: bool | None
    connection: bool | None
    server: bool | None
    encapsulation: bool | None
    explanation: str

    def __str__(self) -> str:
        return self.explanation


@dataclass(frozen=True)
class Protection:
    """What a server keeps of how long and how well an object has to protect
    (`Client.get_protection`). None is that it does not say it, unless it is in
    `unread`. That it says it is not that it does something with it.

    Attributes:
        period: *Protection Period*, in seconds. A year of `Attributes.add_protection` has
            31,557,600.
        level: *Protection Level* (`ProtectionLevel`).
        quantum_safe: *Quantum Safe*.
        unread: The tags of those of the three that the server gave and could not be read,
            since they are not of the type that KMIP says. `get_attributes` has them as they
            came.
    """

    period: int | None
    level: int | None
    quantum_safe: bool | None
    unread: tuple[int, ...] = ()


def _read_readiness(handle: int) -> PostQuantumReadiness:
    """A copy of a `kmip_readiness`: one the library gave, or one it lends."""
    c = _library.lib()
    said = {0: None, 1: True, 2: False}
    ready, connection, server, encapsulation = (
        said[c.kmip_readiness_answer(handle, of)] for of in range(4)
    )
    explanation: bytes = c.kmip_readiness_explanation(handle)
    return PostQuantumReadiness(
        ready, connection, server, encapsulation, explanation=explanation.decode()
    )


# What the clients send, and how each reads the answer.


def _encrypt(
    of: Callable[[bool], CryptographicParameters],
    key: str | Id,
    data: Bytes,
    additional_data: Bytes | None,
) -> EncryptRequest:
    if key is None:
        raise TypeError("the key is a str or an Id, not None")
    buffer(data, "the data")
    return EncryptRequest(
        unique_identifier=key,
        cryptographic_parameters=of(True).to_item(),
        data=data,
        authenticated_encryption_additional_data=additional_data,
    )


def _encrypted(key: str | Id, data: Bytes, answer: EncryptResponse) -> EncryptedData:
    iv, tag = answer.iv_counter_nonce or b"", answer.authenticated_encryption_tag or b""
    encrypted, error = answer.data or b"", c_void_p()
    sizes = len(iv), len(tag), len(encrypted), len(memoryview(data).cast("B"))
    check(_library.lib().kmip_encrypted_check(*sizes, byref(error)), error)
    named = key if answer.unique_identifier is None else answer.unique_identifier
    return EncryptedData(named, iv, encrypted, tag)


def _decrypt(
    of: Callable[[bool], CryptographicParameters],
    encrypted: EncryptedData,
    additional_data: Bytes | None,
) -> DecryptRequest:
    if not isinstance(encrypted, EncryptedData):
        raise TypeError(f"what is decrypted is EncryptedData, not {type(encrypted).__name__}")
    error = c_void_p()
    sizes = len(encrypted.iv), len(encrypted.tag)
    check(_library.lib().kmip_decrypt_check(*sizes, byref(error)), error)
    return DecryptRequest(
        unique_identifier=encrypted.key,
        cryptographic_parameters=of(False).to_item(),
        data=encrypted.data,
        iv_counter_nonce=encrypted.iv,
        authenticated_encryption_tag=encrypted.tag,
        authenticated_encryption_additional_data=additional_data,
    )


def _decrypted(encrypted: EncryptedData, answer: DecryptResponse) -> bytes:
    data, error = answer.data or b"", c_void_p()
    sizes = len(data), len(encrypted.data)
    check(_library.lib().kmip_decrypted_check(*sizes, byref(error)), error)
    return data


def _by_name(name: str) -> LocateRequest:
    return LocateRequest(
        storage_status_mask=StorageStatusMask.ON_LINE_STORAGE | StorageStatusMask.ARCHIVAL_STORAGE,
        attributes=Attributes().add_name(name),
    )


def _found(answer: LocateResponse) -> Found:
    one, error = c_bool(), c_void_p()
    every = tuple(answer.unique_identifiers or ())
    located = None if answer.located_items is None else byref(c_int32(answer.located_items))
    check(
        _library.lib().kmip_located_one(len(every), located, byref(one), byref(error)),
        error,
    )
    return Found(next(iter(every), None) if one.value else None, every)


def _wrapped(key: str | Id, wrapping_key: str | Id, how: int | None) -> GetRequest:
    if key is None:
        raise TypeError("the key is a str or an Id, not None")
    made, error = c_void_p(), c_void_p()
    with_key = _convert.id_pointer(wrapping_key, "the wrapping key")
    call = _library.lib().kmip_get_request_set_wrapped
    of = _shortcuts.mode_of(how)
    check(call(None, byref(made), None, with_key, of, byref(error)), error)
    return GetRequest(unique_identifier=key, key_wrapping_specification=Item._own(made.value))


def _wrapped_key(wrapping_key: str | Id, how: int | None, answer: GetResponse) -> bytes:
    out, error = _new_buffer(), c_void_p()
    with_key = _convert.id_pointer(wrapping_key, "the wrapping key")
    call = _library.lib().kmip_object_wrapped_key
    of = _shortcuts.mode_of(how)
    check(call(answer.object._handle, with_key, of, byref(out), byref(error)), error)
    return _take_buffer(out)


def _seed_of(key: str | Id) -> GetRequest:
    if key is None:
        raise TypeError("the key is a str or an Id, not None")
    return GetRequest(unique_identifier=key, key_format_type=KeyFormatType.SEED_PRIVATE_KEY)


def _seed(answer: GetResponse) -> bytes | None:
    out, error = _new_buffer(), c_void_p()
    call = _library.lib().kmip_object_private_key_seed
    check(call(answer.object._handle, byref(out), byref(error)), error)
    # A seed has 32 bytes or more: an empty one is that there is none.
    return _take_buffer(out) or None


_PROTECTION = (Tag.PROTECTION_PERIOD, Tag.PROTECTION_LEVEL, Tag.QUANTUM_SAFE)


def _protection_of(identifier: str | Id) -> GetAttributesRequest:
    if identifier is None:
        raise TypeError("the object is a str or an Id, not None")
    return GetAttributesRequest(
        unique_identifier=identifier, attribute_references=_shortcuts.references(_PROTECTION)
    )


def _keeping(call: Call | None) -> Call:
    """`call`, for which an attribute that cannot be read is no error, if it does not say."""
    call = call or Call()
    if call.unreadable_attributes:
        return call
    return replace(call, unreadable_attributes=UnreadableAttributes.KEEP)


def _protection(answer: GetAttributesResponse) -> Protection:
    kept: dict[int, Any] = {item.tag: item.value for item in answer.attributes or ()}
    return Protection(
        period=kept.get(Tag.PROTECTION_PERIOD),
        level=kept.get(Tag.PROTECTION_LEVEL),
        quantum_safe=kept.get(Tag.QUANTUM_SAFE),
        unread=tuple(item.tag for item in answer.unread_attributes if item.tag in _PROTECTION),
    )


#: By the name of the call.
_AES_GCM = parameters.aes_gcm
_CHACHA20_POLY1305 = parameters.chacha20_poly1305
