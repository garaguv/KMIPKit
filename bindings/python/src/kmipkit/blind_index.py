"""Finding a row by the exact value of an encrypted column: a second column
holds a keyed fingerprint of the value. From 1.3.0 on (of the package and of
the library); docs/blind-index.md says what it reveals and when not to use it.
"""

from __future__ import annotations

import weakref
from ctypes import byref, c_void_p
from typing import Any, overload

from . import _library
from ._life import Life, Uncopied, received, taken
from ._values import buffer, wipe
from .client import Client
from .envelope import Envelope
from .errors import check
from .item import _received_buffer, _take_buffer, _take_string

__all__ = ["BlindIndex"]


def _lib() -> Any:
    if not _library.has_release("1.3.0"):
        raise NotImplementedError(
            "the kmipkit_c library has no blind index: it needs kmipkit_c 1.3.0 or later"
        )
    return _library.lib()


def _utf8(value: str) -> bytes:
    try:
        return value.encode()
    except UnicodeEncodeError:
        pass
    # Out of the `except`, so that the error is not kept as the context: it
    # carries the whole value.
    raise ValueError("value: it is not valid Unicode text")


class BlindIndex(Uncopied):
    """The fingerprints of one column (`kmip_blind_index` in C): an
    HMAC-SHA-256 of each value, always the same for the same value.

    **Equal values are seen as equal** by whoever reads the table, and how
    often each appears: a column of few possible values must not have one.
    Used by many threads at once. The KMS is asked only to make it. With a
    `kmipkit_c` older than 1.3.0, making one raises `NotImplementedError`.

        sealed_key = BlindIndex.new_key(envelope, client)  # once, and kept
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
        contexts have different fingerprints. The envelope and the client are
        not needed after this. What is not such a key raises
        `kmipkit.Integrity`."""
        lib = _lib()
        k, kl = buffer(sealed_key, "sealed_key")
        c, cl = buffer(context, "context")
        with received(lib.kmip_blind_index_free) as out:
            envelope._call(
                client,
                lambda h, cl_, e: lib.kmip_blind_index_open(
                    h, cl_, k, kl, c, cl, byref(out), byref(e)
                ),
            )
            self._life = Life(taken(out), lib.kmip_blind_index_free, "blind index")
        self._finalizer = weakref.finalize(self, self._life.finalize)

    @staticmethod
    def new_key(envelope: Envelope, client: Client) -> bytes:
        """A new random key for the fingerprints, sealed by `envelope` with
        one *Encrypt* of `client`. The program keeps it, and every program
        that uses the column needs the same: if it is lost, every fingerprint
        must be computed again. `Envelope.rewrap` moves it to another KMS key,
        and the fingerprints do not change."""
        lib = _lib()
        with _received_buffer() as out:
            envelope._call(
                client,
                lambda h, cl_, e: lib.kmip_blind_index_new_key(h, cl_, byref(out), byref(e)),
            )
            return _take_buffer(out)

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
