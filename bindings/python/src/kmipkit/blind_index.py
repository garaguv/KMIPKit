"""Finding a row by the exact value of an encrypted column: a second column
holds a keyed fingerprint of the value. From 1.3.0 on (of the package and of
the library); docs/blind-index.md says what it reveals and when not to use it.
"""

from __future__ import annotations

import weakref
from collections.abc import Callable
from ctypes import byref, c_void_p
from typing import Any, cast, overload

from . import _library
from ._life import Life, Uncopied, received, taken
from ._values import buffer, wipe
from .client import Client
from .envelope import Envelope
from .errors import check
from .item import _received_buffer, _take_buffer, _take_string

__all__ = ["BlindIndex"]


def _lib() -> Any:
    return _library.lib()


def _utf8(value: str) -> bytes:
    try:
        return value.encode()
    except UnicodeEncodeError:
        pass
    # Out of the `except`, so that the error is not kept as the context: it
    # carries the whole value.
    raise ValueError("value: it is not valid Unicode text")


def _sealed(
    envelope: Envelope, client: Client, function: Callable[[Any, Any, Any, Any], int]
) -> bytes:
    """What a function of C puts in a buffer: a sealed key."""
    with _received_buffer() as out:
        envelope._call(client, lambda h, cl_, e: function(h, cl_, out, e))
        return _take_buffer(out)


class BlindIndex(Uncopied):
    """The fingerprints of one column (`kmip_blind_index` in C): an
    HMAC-SHA-256 of each value, always the same for the same value.

    **Equal values are seen as equal** by whoever reads the table, and how
    often each appears: a column of few possible values must not have one.
    Used by many threads at once. The KMS is asked only to make it, and less
    than each method says if the envelope reuses its data keys or keeps them in
    its cache.

        # Once, and kept:
        sealed_key = BlindIndex.new_key(envelope, client, b"customers.iban")
        ibans = BlindIndex(envelope, client, sealed_key, b"customers.iban")
        ibans.fingerprint("ES9121000418450200051332")
    """

    def __init__(
        self,
        envelope: Envelope,
        client: Client,
        sealed_key: bytes | bytearray | memoryview,
        context: bytes | bytearray | memoryview,
    ) -> None:
        """The index of one column, with one *Decrypt* of `client`:
        `sealed_key` is what `new_key` gave, and `context` names the column,
        as `b"customers.iban"`: equal values of columns with different
        contexts have different fingerprints, and the key of another column
        does not open. The envelope and the client are not needed after this.
        What is not such a key raises `kmipkit.Integrity`. A key of no column
        opens for any, and a line of the logs says so: `open_bound` takes
        none."""
        lib = _lib()
        k, kl = buffer(sealed_key, "sealed_key")
        c, cl = buffer(context, "context")
        self._open(
            envelope,
            client,
            lambda h, cl_, out, e: lib.kmip_blind_index_open(
                h, cl_, k, kl, c, cl, byref(out), byref(e)
            ),
        )

    @classmethod
    def open_bound(
        cls,
        envelope: Envelope,
        client: Client,
        sealed_key: bytes | bytearray | memoryview,
        context: bytes | bytearray | memoryview,
    ) -> BlindIndex:
        """The index with a key that is of the column `context` names, and no
        other: one of no column, as every key before 1.6.0, raises
        `kmipkit.Integrity` until `bind_key` binds it. From 1.6.0 on."""
        lib = _lib()
        k, kl = buffer(sealed_key, "sealed_key")
        c, cl = buffer(context, "context")
        index = cls.__new__(cls)
        index._open(
            envelope,
            client,
            lambda h, cl_, out, e: lib.kmip_blind_index_open_bound(
                h, cl_, k, kl, c, cl, byref(out), byref(e)
            ),
        )
        return index

    def _open(
        self, envelope: Envelope, client: Client, function: Callable[[Any, Any, Any, Any], int]
    ) -> None:
        lib = _lib()
        with received(lib.kmip_blind_index_free) as out:
            envelope._call(client, lambda h, cl_, e: function(h, cl_, out, e))
            self._life = Life(taken(out), lib.kmip_blind_index_free, "blind index")
        self._finalizer = weakref.finalize(self, self._life.finalize)

    @staticmethod
    def new_key(
        envelope: Envelope,
        client: Client,
        context: bytes | bytearray | memoryview = cast(bytes, None),  # noqa: B008
    ) -> bytes:
        """A new random key for the fingerprints of the column that `context`
        names, sealed by `envelope` with one *Encrypt* of `client`: it opens
        for that column alone. The program keeps it, and every program that
        uses the column needs the same: if it is lost, every fingerprint must
        be computed again. `Envelope.rewrap` moves it to another KMS key, and
        the fingerprints do not change. For a key of no column,
        `new_key_for_any_column`."""
        lib = _lib()
        # Not given, as in 1.x, or None: a type checker lets the first pass.
        if context is None:
            raise TypeError(
                "context is required: give the name of the column, "
                "or call BlindIndex.new_key_for_any_column"
            )
        c, cl = buffer(context, "context")
        return _sealed(
            envelope,
            client,
            lambda h, cl_, out, e: lib.kmip_blind_index_new_key(
                h, cl_, c, cl, byref(out), byref(e)
            ),
        )

    @staticmethod
    def new_key_for_any_column(envelope: Envelope, client: Client) -> bytes:
        """A new random key that opens for any column, as those of 1.5: for one
        that several columns share, or that a program older than 1.6.0 reads.
        For any other, `new_key`. From 2.0.0 on."""
        lib = _lib()
        return _sealed(
            envelope,
            client,
            lambda h, cl_, out, e: lib.kmip_blind_index_new_key_for_any_column(
                h, cl_, byref(out), byref(e)
            ),
        )

    @staticmethod
    def bind_key(
        envelope: Envelope,
        client: Client,
        sealed_key: bytes | bytearray | memoryview,
        context: bytes | bytearray | memoryview,
    ) -> bytes:
        """The key `sealed_key`, of no column or already of the one `context`
        names, sealed again for that column alone, with one *Decrypt* and one
        *Encrypt* of `client`. **The fingerprints do not change.** One key that
        several columns share gives one for each. From 1.6.0 on."""
        lib = _lib()
        k, kl = buffer(sealed_key, "sealed_key")
        c, cl = buffer(context, "context")
        return _sealed(
            envelope,
            client,
            lambda h, cl_, out, e: lib.kmip_blind_index_bind_key(
                h, cl_, k, kl, c, cl, byref(out), byref(e)
            ),
        )

    @overload
    def fingerprint(self, value: None) -> None: ...
    @overload
    def fingerprint(self, value: str | bytes | bytearray | memoryview) -> str: ...
    def fingerprint(self, value: str | bytes | bytearray | memoryview | None) -> str | None:
        """The fingerprint of a value, a text being its UTF-8: 64 hexadecimal
        digits in lower case; `None` for `None`. Upper case, accents and
        spaces count: write a value in one way before this, when it is stored
        and when it is looked for."""
        if value is None:
            return None
        v, vl = buffer(_utf8(value) if isinstance(value, str) else value, "value")
        lib, error = _lib(), c_void_p()
        try:
            with received(lib.kmip_string_free) as out:
                with self._life.call() as handle:
                    status = lib.kmip_blind_index_fingerprint(
                        handle, v, vl, byref(out), byref(error)
                    )
                check(status, error)
                return _take_string(taken(out))
        finally:
            wipe(v)

    def close(self) -> None:
        """Frees the index, erasing its key. Waits for the calls running."""
        self._life.close()
        if self._life.freed:
            self._finalizer.detach()

    def __enter__(self) -> BlindIndex:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
