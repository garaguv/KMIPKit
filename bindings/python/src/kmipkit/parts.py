"""Data that goes to the server in several requests, for what is not whole in memory:
`client.encrypt_parts(...)`, `client.hash_parts(...)` and the others.

One part is always held back here, so what `add` gave lacks the end until `finish`. What
comes back is checked: that there is a tag where there has to be one, that a result is
there, and how much came out (with CBC, ECB and PCBC, as far as the padding lets one know).
Whatever could not be added, for any reason, closes the parts, and the data has to begin
again; no part is ever sent twice, whatever `Retry` says. From 2.0.0 on.
"""

from __future__ import annotations

import os
import weakref
from collections.abc import Coroutine, Iterator
from contextlib import contextmanager
from ctypes import byref, c_void_p, sizeof, string_at
from typing import TYPE_CHECKING, Any, Generic, TypeVar, cast

from . import _convert, _ffi, _library, _shortcuts
from ._core import Bytes, Call, Id, Request, Response
from ._life import Life, Uncopied, received, taken
from ._values import buffer, limit_of_size, wipe
from ._values import text as c_text
from .errors import check
from .item import Item
from .operations import (
    DecryptRequest,
    DecryptResponse,
    EncryptRequest,
    EncryptResponse,
    HashRequest,
    HashResponse,
    MacRequest,
    MacResponse,
    MacVerifyRequest,
    MacVerifyResponse,
    SignatureVerifyRequest,
    SignatureVerifyResponse,
    SignRequest,
    SignResponse,
)

if TYPE_CHECKING:
    from ._convert import Structure
    from .aio import AsyncClient
    from .client import Client

_R = TypeVar("_R", bound=Response)


class Unverified:
    """A piece of plaintext that nobody has verified: what `add` gives of a *Decrypt*.

    A server may give it before it looks at the tag, and if `finish` is refused all of it
    is false. Without a tag (CBC, CTR) nothing ever says that it is right. Its text does
    not show it."""

    __slots__ = ("_data",)

    def __init__(self, data: bytes) -> None:
        self._data = data

    @property
    def unverified_bytes(self) -> bytes:
        """The plaintext: to keep apart until `finish` ends well. Without a tag, nothing
        verifies it."""
        return self._data

    def __repr__(self) -> str:
        return "<unverified>"


def _path(source: str | os.PathLike[str]) -> bytes:
    return c_text(os.fspath(source), "source")


class _Begun(Generic[_R], Uncopied):
    """The parts of a request, of a client that blocks or of one that does not."""

    def __init__(
        self, client: Any, request: Request[_R], call: Call | None, new: str, free: str
    ) -> None:
        library = _library.lib()
        self._client = client
        self._response = request._RESPONSE
        keep = _convert.Keep()
        error = c_void_p()
        with received(getattr(library, free)) as handle:
            try:
                c_request = _convert.request_to_c(request, keep)
                c_call = _convert.call_to_c(call, keep)
                with client._life.call() as given:
                    status = getattr(library, new)(
                        getattr(client, "_c_client", given),
                        request.OPERATION,
                        byref(c_request),
                        c_call,
                        byref(handle),
                        byref(error),
                    )
            finally:
                keep.wipe()
            check(status, error)
            self._life = Life(
                taken(handle), getattr(library, free), "data in parts", one_at_a_time=True
            )
        self._shut = (
            library.kmip_parts_close
            if free == "kmip_parts_free"
            else library.kmip_async_parts_close
        )
        self._finalizer = weakref.finalize(self, self._life.finalize)

    @contextmanager
    def _adding(self) -> Iterator[None]:
        """What is added in it closes the parts unless it ends well for the program: with
        what comes after, the result would be of other data."""
        try:
            yield
        except BaseException:
            self._life.also_inside(self._shut)
            raise

    def close(self) -> None:
        """Ends the parts, finished or not. Closing again does nothing."""
        self._life.close()
        if self._life.freed:
            self._finalizer.detach()

    @property
    def closed(self) -> bool:
        """Whether `close` was called."""
        return self._life.closed


class _Parts(_Begun[_R]):
    def __init__(self, client: Client, request: Request[_R], call: Call | None) -> None:
        super().__init__(client, request, call, "kmip_parts_new", "kmip_parts_free")

    def __enter__(self: _S) -> _S:
        return self

    def __exit__(self, *exception: object) -> None:
        self.close()

    def _add(self, data: Bytes, function: str) -> bytes:
        with self._adding():
            return self._add_one(data, function)

    def _add_one(self, data: Bytes, function: str) -> bytes:
        given, length = buffer(data, "data")
        out = _ffi.kmip_buffer(size=sizeof(_ffi.kmip_buffer))
        error = c_void_p()
        library = _library.lib()
        try:
            # The client first: nothing it calls meanwhile can close it.
            with self._client._life.call(), self._life.call() as parts:
                status = getattr(library, function)(parts, given, length, byref(out), byref(error))
            check(status, error)
            return string_at(out.data, out.len) if out.len else b""
        finally:
            library.kmip_buffer_free(byref(out))
            wipe(given)

    def finish(self) -> _R:
        """Sends the last part, and gives the answer of the operation: what was left of
        the output, and the tag and the IV, the signature, the MAC, the digest or whether
        it is valid. Those are never missing: if the server gives none, it raises."""
        c_response = self._response._C()
        c_response.size = sizeof(self._response._C)  # as its _INIT macro sets it
        error = c_void_p()
        try:
            with self._client._life.call(), self._life.call() as parts:
                status = _library.lib().kmip_parts_finish(parts, byref(c_response), byref(error))
            check(status, error)
            return cast(_R, _convert.payload_from_c(self._response, c_response))
        finally:
            _library.lib().kmip_response_free(byref(c_response))


_S = TypeVar("_S", bound="_Parts[Any]")


class Parts(_Parts[_R]):
    """Data in parts of an operation that gives its result at the end.

        with client.hash_parts(CryptographicParameters(hashing_algorithm=...)) as parts:
            for block in blocks:
                parts.add(block)
            digest = parts.finish().data

    Meanwhile the client sends nothing else. What could not be added closes the parts."""

    def add(self, data: Bytes) -> None:
        """Adds data, of any length. The part before leaves."""
        self._add(data, "kmip_parts_add")

    def file(self, source: str | os.PathLike[str], part_size: int = 0) -> _R:
        """Adds a file, from its beginning to its end, in parts of `part_size` bytes (from
        16 to 16 MiB; 0: 64 KiB), and finishes."""
        with self._adding():
            path, size = _path(source), limit_of_size(part_size, "part_size")
            error = c_void_p()
            with self._client._life.call(), self._life.call() as parts:
                status = _library.lib().kmip_parts_add_file(parts, path, size, byref(error))
            check(status, error)
        return self.finish()


class EncryptParts(_Parts[EncryptResponse]):
    """An *Encrypt* in parts. The ciphertext is what each `add` gave, one after another,
    and then the `data` of `finish`, which has the IV and the tag too. For a file,
    `Envelope.seal_file` keeps them together."""

    def add(self, data: Bytes) -> bytes:
        """Adds data, of any length. The part before leaves, and what the server gave for
        it comes back: often nothing, which is no sign of a failure."""
        return self._add(data, "kmip_parts_add")


class DecryptParts(_Parts[DecryptResponse]):
    """A *Decrypt* in parts, whose plaintext is not verified until `finish` ends well."""

    def add(self, data: Bytes) -> Unverified:
        """Adds ciphertext, of any length. The part before leaves, and the plaintext the
        server gave for it comes back."""
        return Unverified(self._add(data, "kmip_decrypt_parts_add"))


class _AsyncParts(_Begun[_R]):
    def __init__(self, client: AsyncClient, request: Request[_R], call: Call | None) -> None:
        super().__init__(client, request, call, "kmip_async_parts_new", "kmip_async_parts_free")
        # How many pieces were given to be added, and how many of them went in.
        self._given = 0
        self._went_in = 0

    def _turn(self) -> int:
        """The number of the next piece, taken when it is given and not when its coroutine
        begins: a task that is cancelled before that never begins it."""
        self._given += 1
        return self._given

    def _all_before(self, turn: int) -> None:
        """Closes the parts if a piece before `turn` did not go in: what comes now would be
        joined to what came before it."""
        if self._went_in != turn - 1:
            self._life.also_inside(self._shut)

    async def __aenter__(self: _A) -> _A:
        return self

    async def __aexit__(self, *exception: object) -> None:
        self.close()

    async def _give(self, function: str, how: Any, *given: object) -> Any:
        from .aio import _COMPLETION, _waited

        def give(_: int, ticket: int, error: Any) -> int:
            with self._life.call() as parts:
                send = getattr(_library.lib(), function)
                status: int = send(parts, *given, _COMPLETION, ticket, error)
            return status

        return await _waited(self._client._submit(how, give))

    async def _add(self, turn: int, data: Bytes, function: str) -> bytes:
        from .aio import _PIECE

        with self._adding():
            self._all_before(turn)
            given, length = buffer(data, "data")
            try:
                piece: bytes = await self._give(function, _PIECE, given, length)
            finally:
                wipe(given)
        self._went_in = turn
        return piece

    async def finish(self) -> _R:
        """`Parts.finish` without blocking."""
        self._all_before(self._given + 1)
        return cast(_R, await self._give("kmip_async_parts_finish", self._response))


_A = TypeVar("_A", bound="_AsyncParts[Any]")


class AsyncParts(_AsyncParts[_R]):
    """`Parts` without blocking, of a client that `await pool.acquire()` gave. One part
    is awaited before the next is added. A part whose task is cancelled, at any moment,
    also before it begins, closes them."""

    def add(self, data: Bytes) -> Coroutine[Any, Any, None]:
        """`Parts.add` without blocking."""

        async def added(turn: int) -> None:
            await self._add(turn, data, "kmip_async_parts_add")

        return added(self._turn())

    def file(self, source: str | os.PathLike[str], part_size: int = 0) -> Coroutine[Any, Any, _R]:
        """`Parts.file` without blocking: the file is read on another thread."""

        async def added(turn: int) -> _R:
            from .aio import _PIECE

            with self._adding():
                self._all_before(turn)
                path, size = _path(source), limit_of_size(part_size, "part_size")
                await self._give("kmip_async_parts_add_file", _PIECE, path, size)
            self._went_in = turn
            return await self.finish()

        return added(self._turn())


class AsyncEncryptParts(_AsyncParts[EncryptResponse]):
    """`EncryptParts` without blocking."""

    def add(self, data: Bytes) -> Coroutine[Any, Any, bytes]:
        """`EncryptParts.add` without blocking."""
        return self._add(self._turn(), data, "kmip_async_parts_add")


class AsyncDecryptParts(_AsyncParts[DecryptResponse]):
    """`DecryptParts` without blocking."""

    def add(self, data: Bytes) -> Coroutine[Any, Any, Unverified]:
        """`DecryptParts.add` without blocking."""

        async def added(turn: int) -> Unverified:
            return Unverified(await self._add(turn, data, "kmip_async_decrypt_parts_add"))

        return added(self._turn())


class InParts:
    """The operations of a `Client` whose data goes in several requests."""

    def encrypt_parts(
        self,
        unique_identifier: str | Id,
        *,
        cryptographic_parameters: Item | Structure,
        iv_counter_nonce: Bytes | None = None,
        authenticated_encryption_additional_data: Bytes | None = None,
        call: Call | None = None,
    ) -> EncryptParts:
        """*Encrypt* of data that is given in parts:
        the *Block Cipher Mode* has to be said, and the *Tag Length* of GCM; the IV too,
        unless *Random IV* asks the server for one.
        From 2.0.0 on.

        Rust: `client.encrypt(id, b"").in_parts()`.
        """
        request = EncryptRequest(
            unique_identifier=_shortcuts.given(unique_identifier),
            cryptographic_parameters=cryptographic_parameters,
            iv_counter_nonce=iv_counter_nonce,
            authenticated_encryption_additional_data=authenticated_encryption_additional_data,
        )
        return EncryptParts(cast("Client", self), request, call)

    def decrypt_parts(
        self,
        unique_identifier: str | Id,
        *,
        cryptographic_parameters: Item | Structure,
        iv_counter_nonce: Bytes | None = None,
        authenticated_encryption_additional_data: Bytes | None = None,
        authenticated_encryption_tag: Bytes | None = None,
        call: Call | None = None,
    ) -> DecryptParts:
        """*Decrypt* of data that is given in parts:
        nothing says that the plaintext is right until `finish`: see `Unverified`.
        From 2.0.0 on.

        Rust: `client.decrypt(id, b"").in_parts()`.
        """
        request = DecryptRequest(
            unique_identifier=_shortcuts.given(unique_identifier),
            cryptographic_parameters=cryptographic_parameters,
            iv_counter_nonce=iv_counter_nonce,
            authenticated_encryption_additional_data=authenticated_encryption_additional_data,
            authenticated_encryption_tag=authenticated_encryption_tag,
        )
        return DecryptParts(cast("Client", self), request, call)

    def sign_parts(
        self,
        unique_identifier: str | Id,
        *,
        cryptographic_parameters: Item | Structure | None = None,
        call: Call | None = None,
    ) -> Parts[SignResponse]:
        """*Sign* of data that is given in parts.
        From 2.0.0 on.

        Rust: `client.sign(id, b"").in_parts()`.
        """
        request = SignRequest(
            unique_identifier=_shortcuts.given(unique_identifier),
            cryptographic_parameters=cryptographic_parameters,
        )
        return Parts(cast("Client", self), request, call)

    def signature_verify_parts(
        self,
        unique_identifier: str | Id,
        signature_data: Bytes,
        *,
        cryptographic_parameters: Item | Structure | None = None,
        call: Call | None = None,
    ) -> Parts[SignatureVerifyResponse]:
        """*Signature Verify* of data that is given in parts.
        From 2.0.0 on.

        Rust: `client.signature_verify(id, b"", signature).in_parts()`.
        """
        request = SignatureVerifyRequest(
            unique_identifier=_shortcuts.given(unique_identifier),
            signature_data=signature_data,
            cryptographic_parameters=cryptographic_parameters,
        )
        return Parts(cast("Client", self), request, call)

    def mac_parts(
        self,
        unique_identifier: str | Id,
        *,
        cryptographic_parameters: Item | Structure | None = None,
        call: Call | None = None,
    ) -> Parts[MacResponse]:
        """*MAC* of data that is given in parts.
        From 2.0.0 on.

        Rust: `client.mac(id, b"").in_parts()`.
        """
        request = MacRequest(
            unique_identifier=_shortcuts.given(unique_identifier),
            cryptographic_parameters=cryptographic_parameters,
        )
        return Parts(cast("Client", self), request, call)

    def mac_verify_parts(
        self,
        unique_identifier: str | Id,
        mac_data: Bytes,
        *,
        cryptographic_parameters: Item | Structure | None = None,
        call: Call | None = None,
    ) -> Parts[MacVerifyResponse]:
        """*MAC Verify* of data that is given in parts.
        From 2.0.0 on.

        Rust: `client.mac_verify(id, b"", mac).in_parts()`.
        """
        request = MacVerifyRequest(
            unique_identifier=_shortcuts.given(unique_identifier),
            mac_data=mac_data,
            cryptographic_parameters=cryptographic_parameters,
        )
        return Parts(cast("Client", self), request, call)

    def hash_parts(
        self,
        cryptographic_parameters: Item | Structure,
        *,
        call: Call | None = None,
    ) -> Parts[HashResponse]:
        """*Hash* of data that is given in parts.
        From 2.0.0 on.

        Rust: `client.hash(parameters, b"").in_parts()`.
        """
        request = HashRequest(cryptographic_parameters=cryptographic_parameters)
        return Parts(cast("Client", self), request, call)


class AsyncInParts:
    """The operations of an `AsyncClient` whose data goes in several requests. They send
    nothing yet, so they are not awaited."""

    def encrypt_parts(
        self,
        unique_identifier: str | Id,
        *,
        cryptographic_parameters: Item | Structure,
        iv_counter_nonce: Bytes | None = None,
        authenticated_encryption_additional_data: Bytes | None = None,
        call: Call | None = None,
    ) -> AsyncEncryptParts:
        """*Encrypt* of data that is given in parts:
        the *Block Cipher Mode* has to be said, and the *Tag Length* of GCM; the IV too,
        unless *Random IV* asks the server for one.
        From 2.0.0 on.

        Rust: `client.encrypt(id, b"").in_parts()`.
        """
        request = EncryptRequest(
            unique_identifier=_shortcuts.given(unique_identifier),
            cryptographic_parameters=cryptographic_parameters,
            iv_counter_nonce=iv_counter_nonce,
            authenticated_encryption_additional_data=authenticated_encryption_additional_data,
        )
        return AsyncEncryptParts(cast("AsyncClient", self), request, call)

    def decrypt_parts(
        self,
        unique_identifier: str | Id,
        *,
        cryptographic_parameters: Item | Structure,
        iv_counter_nonce: Bytes | None = None,
        authenticated_encryption_additional_data: Bytes | None = None,
        authenticated_encryption_tag: Bytes | None = None,
        call: Call | None = None,
    ) -> AsyncDecryptParts:
        """*Decrypt* of data that is given in parts:
        nothing says that the plaintext is right until `finish`: see `Unverified`.
        From 2.0.0 on.

        Rust: `client.decrypt(id, b"").in_parts()`.
        """
        request = DecryptRequest(
            unique_identifier=_shortcuts.given(unique_identifier),
            cryptographic_parameters=cryptographic_parameters,
            iv_counter_nonce=iv_counter_nonce,
            authenticated_encryption_additional_data=authenticated_encryption_additional_data,
            authenticated_encryption_tag=authenticated_encryption_tag,
        )
        return AsyncDecryptParts(cast("AsyncClient", self), request, call)

    def sign_parts(
        self,
        unique_identifier: str | Id,
        *,
        cryptographic_parameters: Item | Structure | None = None,
        call: Call | None = None,
    ) -> AsyncParts[SignResponse]:
        """*Sign* of data that is given in parts.
        From 2.0.0 on.

        Rust: `client.sign(id, b"").in_parts()`.
        """
        request = SignRequest(
            unique_identifier=_shortcuts.given(unique_identifier),
            cryptographic_parameters=cryptographic_parameters,
        )
        return AsyncParts(cast("AsyncClient", self), request, call)

    def signature_verify_parts(
        self,
        unique_identifier: str | Id,
        signature_data: Bytes,
        *,
        cryptographic_parameters: Item | Structure | None = None,
        call: Call | None = None,
    ) -> AsyncParts[SignatureVerifyResponse]:
        """*Signature Verify* of data that is given in parts.
        From 2.0.0 on.

        Rust: `client.signature_verify(id, b"", signature).in_parts()`.
        """
        request = SignatureVerifyRequest(
            unique_identifier=_shortcuts.given(unique_identifier),
            signature_data=signature_data,
            cryptographic_parameters=cryptographic_parameters,
        )
        return AsyncParts(cast("AsyncClient", self), request, call)

    def mac_parts(
        self,
        unique_identifier: str | Id,
        *,
        cryptographic_parameters: Item | Structure | None = None,
        call: Call | None = None,
    ) -> AsyncParts[MacResponse]:
        """*MAC* of data that is given in parts.
        From 2.0.0 on.

        Rust: `client.mac(id, b"").in_parts()`.
        """
        request = MacRequest(
            unique_identifier=_shortcuts.given(unique_identifier),
            cryptographic_parameters=cryptographic_parameters,
        )
        return AsyncParts(cast("AsyncClient", self), request, call)

    def mac_verify_parts(
        self,
        unique_identifier: str | Id,
        mac_data: Bytes,
        *,
        cryptographic_parameters: Item | Structure | None = None,
        call: Call | None = None,
    ) -> AsyncParts[MacVerifyResponse]:
        """*MAC Verify* of data that is given in parts.
        From 2.0.0 on.

        Rust: `client.mac_verify(id, b"", mac).in_parts()`.
        """
        request = MacVerifyRequest(
            unique_identifier=_shortcuts.given(unique_identifier),
            mac_data=mac_data,
            cryptographic_parameters=cryptographic_parameters,
        )
        return AsyncParts(cast("AsyncClient", self), request, call)

    def hash_parts(
        self,
        cryptographic_parameters: Item | Structure,
        *,
        call: Call | None = None,
    ) -> AsyncParts[HashResponse]:
        """*Hash* of data that is given in parts.
        From 2.0.0 on.

        Rust: `client.hash(parameters, b"").in_parts()`.
        """
        request = HashRequest(cryptographic_parameters=cryptographic_parameters)
        return AsyncParts(cast("AsyncClient", self), request, call)


__all__ = [
    "AsyncDecryptParts",
    "AsyncEncryptParts",
    "AsyncParts",
    "DecryptParts",
    "EncryptParts",
    "Parts",
    "Unverified",
]
