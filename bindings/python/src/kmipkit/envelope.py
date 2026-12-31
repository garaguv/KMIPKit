"""Envelope encryption: data sealed here with a key of its own, used once,
that a key of the KMS protects. The KMS sees 32 bytes per message, never the
data, and its key never leaves it. From 1.1.0 on (of the package and of the
library); docs/envelope.md says what it is and what each setting costs.
"""

from __future__ import annotations

import io
import os
import sys
import threading
import weakref
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, nullcontext
from ctypes import (
    POINTER,
    byref,
    c_char,
    c_char_p,
    c_size_t,
    c_void_p,
    cast,
    memmove,
    memset,
    sizeof,
    string_at,
)
from dataclasses import dataclass
from typing import Any, ClassVar, Protocol

from . import _ffi, _library
from ._convert import id_pointer
from ._core import Id
from ._life import Life, Uncopied, received, taken
from ._values import Time, buffer, milliseconds
from ._values import text as c_text
from .client import Client, _expect_client
from .errors import KmipError, check, error_from
from .item import _new_buffer

__all__ = ["Envelope", "Reader", "RewrapReport", "SealedInfo", "Writer"]


class Reader(Protocol):
    """What a stream is read from: a binary file object, `io.BytesIO`..."""

    def read(self, size: int = -1, /) -> bytes | None: ...


class Writer(Protocol):
    """What a stream is written to: a binary file object, `io.BytesIO`...

    `write` gives how many bytes it took, as those of Python do: it is called
    again with the rest until it has taken all. One that took none raises, and
    so does `None` from an `io.RawIOBase`, which says the same. `None` from
    any other writer is that it took all.
    """

    def write(self, data: bytes, /) -> object: ...


def _lib() -> Any:
    return _library.lib()


@dataclass(frozen=True)
class SealedInfo:
    """What sealed data says of itself, read without the KMS
    (`kmip_sealed_info` in C). Nothing of it is authenticated until the data
    is opened.

    Attributes:
        key: The *Unique Identifier* of the KMS key it names.
        segment_size: The size of its segments.
        header_size: The size of its header.
        sealed_size: Its size, header included.
        plaintext_size: The size of the data once opened.
    """

    key: str
    segment_size: int
    header_size: int
    sealed_size: int
    plaintext_size: int


@dataclass(frozen=True)
class RewrapReport:
    """What `Envelope.rewrap_files` did (`kmip_rewrap_report` in C).

    Attributes:
        rewrapped: How many files this run rewrapped.
        already: How many were already under the envelope's key.
        failed: Each file that failed, in order, with its exception (one
            given twice is here once, with its last); it was
            left as it was, unless the exception says that it was replaced.
    """

    rewrapped: int
    already: int
    failed: dict[str, KmipError]


def _info(out: c_void_p) -> SealedInfo:
    pointer = cast(out, POINTER(_ffi.kmip_sealed_info))
    try:
        c = pointer.contents
        return SealedInfo(
            key=(c.key or b"").decode("utf-8"),
            segment_size=c.segment_size,
            header_size=c.header_size,
            sealed_size=c.sealed_size,
            plaintext_size=c.plaintext_size,
        )
    finally:
        _library.lib().kmip_sealed_info_free(pointer)


def _context(context: bytes | bytearray | memoryview) -> tuple[Any, int]:
    return buffer(context, "context")


class _Streams:
    """The streams of a call, and what they raised: nothing may cross into C."""

    def __init__(self, reader: Reader, writer: Writer) -> None:
        self.reader = reader
        self.writer = writer
        self.failure: BaseException | None = None


def _in_range(name: str, value: int, largest: int) -> None:
    """ctypes takes any integer and keeps its low bits: -1 would be the largest."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= largest:
        raise ValueError(f"{name} is a whole number from 0 to {largest}, not {value!r}")


_STREAMS: dict[int, _Streams] = {}
_STREAMS_LOCK = threading.Lock()


def _read_stream(user: int, out: int, capacity: int, read: int) -> int:
    streams = _STREAMS.get(user or 0)
    if streams is None:
        return 2
    try:
        if streams.failure is not None:
            return 1
        chunk = streams.reader.read(min(capacity, 1 << 20))
        if chunk is None:
            raise BlockingIOError("the reader has no data now: give a blocking one")
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise TypeError(
                f"the reader gave {type(chunk).__name__}, not bytes: open it in binary mode"
            )
        chunk = bytes(chunk)
        size = len(chunk)
        # The library's buffer has room for `capacity` bytes, no more.
        if size > capacity:
            raise ValueError(f"the reader gave {size} bytes when asked for {capacity}")
        if size:
            memmove(out, chunk, size)
        cast(read, POINTER(c_size_t))[0] = size
        return 0
    except BaseException as failure:  # noqa: BLE001 - raised again once C returns
        streams.failure = failure
        return 1


def _write_stream(user: int, data: int, length: int) -> int:
    streams = _STREAMS.get(user or 0)
    if streams is None:
        return 2
    try:
        if streams.failure is not None:
            return 1
        rest = string_at(data, length)
        while rest:
            took = streams.writer.write(rest)
            if took is None and isinstance(streams.writer, io.RawIOBase):
                raise BlockingIOError("the writer takes no data now: give a blocking one")
            if isinstance(took, bool) or not isinstance(took, int):
                break
            if took <= 0:
                raise OSError(f"the writer took none of the {len(rest)} bytes it was given")
            rest = rest[took:]
        return 0
    except BaseException as failure:  # noqa: BLE001 - raised again once C returns
        streams.failure = failure
        return 1


_read = _ffi.kmip_read_function(_read_stream)
_write = _ffi.kmip_write_function(_write_stream)


@contextmanager
def _interrupted(streams: _Streams) -> Iterator[None]:
    """Keeps what the handler of a signal raises between C and a stream.

    Python runs the handler of a signal that came while C ran as the next
    function that C calls begins, before its `try`. What the handler raises
    there (a time limit, Ctrl-C) ctypes only tells to `sys.unraisablehook`, and
    C may go on as if the bytes had been read or written. So it is taken there,
    as what a stream raised. Only the main thread runs those handlers.
    """
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    main = threading.get_ident()
    before = sys.unraisablehook

    def hook(unraisable: Any) -> None:
        trace = unraisable.exc_traceback
        if (
            threading.get_ident() == main
            and trace is not None
            and trace.tb_frame.f_code in (_read_stream.__code__, _write_stream.__code__)
        ):
            if streams.failure is None:
                streams.failure = unraisable.exc_value or unraisable.exc_type()
        else:
            before(unraisable)

    sys.unraisablehook = hook
    try:
        yield
    finally:
        # Unless a stream put another there.
        if sys.unraisablehook is hook:
            sys.unraisablehook = before


class Envelope(Uncopied):
    """Seals and opens data with a KMS key (`kmip_envelope` in C).

    The context is bytes of the caller's, not stored, that must be the same
    to open. Data that was changed, or a context or KMS key that is another,
    raises `kmipkit.Integrity`. It opens only with its own key and those
    given to `accept`: the identifier in the data is not trusted.
    Synchronous only. One envelope is used by many threads at once, each
    with its own client (a `Pool` gives them); its settings wait for the
    calls running.

        envelope = kmipkit.Envelope(key)
        sealed = envelope.seal(client, data, b"users.iban")
        opened = envelope.open(client, sealed, b"users.iban")
    """

    #: The size of the segments unless `segment_size` says another: 64 KiB.
    SEGMENT_SIZE: ClassVar[int] = _ffi.KMIP_ENVELOPE_SEGMENT_SIZE
    #: The smallest size `segment_size` takes: 16 bytes.
    MIN_SEGMENT_SIZE: ClassVar[int] = _ffi.KMIP_ENVELOPE_MIN_SEGMENT_SIZE
    #: The largest size `segment_size` takes: 16 MiB.
    MAX_SEGMENT_SIZE: ClassVar[int] = _ffi.KMIP_ENVELOPE_MAX_SEGMENT_SIZE
    #: How many bytes a reused data key seals unless `reuse_data_key_bytes`
    #: says another number: 1 GiB.
    REUSE_BYTES: ClassVar[int] = _ffi.KMIP_ENVELOPE_REUSE_BYTES
    #: The most messages one data key seals, whatever `reuse_data_key` is told: 2**32.
    MAX_REUSE_MESSAGES: ClassVar[int] = _ffi.KMIP_ENVELOPE_MAX_REUSE_MESSAGES
    #: The most bytes one reused data key seals, whatever `reuse_data_key_bytes`
    #: is told: 1 TiB.
    MAX_REUSE_BYTES: ClassVar[int] = _ffi.KMIP_ENVELOPE_MAX_REUSE_BYTES

    def __init__(self, key: str | Id) -> None:
        """An envelope that seals with the KMS key `key` (its *Unique
        Identifier*: an AES key, *Active*, that may *Encrypt* and *Decrypt*)
        and opens only what it sealed."""
        lib = _lib()
        error = c_void_p()
        with received(lib.kmip_envelope_free) as out:
            check(lib.kmip_envelope_new(id_pointer(key, "key"), byref(out), byref(error)), error)
            self._life = Life(taken(out), lib.kmip_envelope_free, "envelope")
        self._finalizer = weakref.finalize(self, self._life.finalize)
        self._key = key
        # Calls share it; a setting has it alone.
        self._settings = threading.Condition(threading.Lock())
        self._calls = 0

    @property
    def key(self) -> str | Id:
        """The *Unique Identifier* of the KMS key it seals with. From 1.4.0 on."""
        return self._key

    def _set(self, call: Any) -> Envelope:
        error = c_void_p()
        if self._life.here:
            raise RuntimeError(
                "the envelope is in a call on this thread: a function it calls (a stream, "
                "a trace, a request hook) cannot change its settings"
            )
        with self._settings:
            while self._calls:
                self._settings.wait()
            with self._life.call() as handle:
                status = call(handle, error)
        check(status, error)
        return self

    def accept(self, key: str | Id) -> Envelope:
        """Also opens (and rewraps) data sealed with the KMS key `key`: an
        older one, after a rotation."""
        named = id_pointer(key, "key")
        return self._set(lambda h, e: _lib().kmip_envelope_accept(h, named, byref(e)))

    def accept_any_key(self) -> Envelope:
        """Opens data sealed with any KMS key the client may use. Off by
        default: whoever can write sealed data then chooses the key it is
        opened with."""
        return self._set(lambda h, e: _lib().kmip_envelope_accept_any_key(h, byref(e)))

    def suite(self, suite: int) -> Envelope:
        """The suite of what it seals: 1, the default, or 2, for a program
        that must use approved cryptography (docs/fips.md). A library before
        1.5.0 does not open 2. Any other number makes sealing fail. Opening
        reads the suite from the data, and rewrapping keeps it
        (docs/envelope.md). From 1.5.0 on."""
        _in_range("suite", suite, 2**32 - 1)
        return self._set(lambda h, e: _lib().kmip_envelope_set_suite(h, suite, byref(e)))

    def segment_size(self, size: int) -> Envelope:
        """The size of the segments it seals, 16 bytes to 16 MiB; 64 KiB by
        default."""
        _in_range("size", size, 2**32 - 1)
        return self._set(lambda h, e: _lib().kmip_envelope_set_segment_size(h, size, byref(e)))

    def reuse_data_key(self, messages: int, seconds: Time) -> Envelope:
        """Seals up to `messages` messages with one data key, within
        `seconds` and up to the bytes of `reuse_data_key_bytes`. Off by
        default; zero for either turns it off, and more than 2**32 messages
        count as 2**32. A KMS key revoked still seals until the time passes,
        or `clear_data_keys`."""
        _in_range("messages", messages, 2**64 - 1)
        ms = _milliseconds(seconds)
        return self._set(
            lambda h, e: _lib().kmip_envelope_set_reuse_data_key(h, messages, ms, byref(e))
        )

    def reuse_data_key_bytes(self, size: int) -> Envelope:
        """How many bytes of data a data key reused by `reuse_data_key`
        seals: 1 GiB by default, and more than 1 TiB counts as 1 TiB. A
        message that would pass it gets a new data key; the size of a stream
        counts at its end. Zero turns the reuse off."""
        _in_range("size", size, 2**64 - 1)
        return self._set(
            lambda h, e: _lib().kmip_envelope_set_reuse_data_key_bytes(h, size, byref(e))
        )

    def cache_data_keys(self, entries: int, seconds: Time) -> Envelope:
        """Keeps up to `entries` data keys the KMS opened, each for at most
        `seconds`. Off by default; zero for either turns it off. A KMS key
        revoked, or a permission withdrawn, still opens until the time
        passes, or `clear_data_keys`; and the keys kept open for every client
        the envelope is used with."""
        _in_range("entries", entries, 2 ** (8 * sizeof(c_size_t)) - 1)
        ms = _milliseconds(seconds)
        return self._set(
            lambda h, e: _lib().kmip_envelope_set_cache_data_keys(h, entries, ms, byref(e))
        )

    def clear_data_keys(self) -> None:
        """Erases the data keys kept to seal and to open with, without
        waiting for the calls running: the next message of each kind asks the
        KMS. For when the KMS key was revoked or a permission withdrawn. A
        function that a call of the envelope calls (a stream, a trace, a
        request hook) may call it too."""
        error = c_void_p()
        # In such a function, the call it is in keeps the handle.
        inside = self._life.here and self._life.handle is not None
        with nullcontext(self._life.handle) if inside else self._shared() as handle:
            status = _lib().kmip_envelope_clear_data_keys(handle, byref(error))
        check(status, error)

    @contextmanager
    def _shared(self) -> Iterator[int]:
        """The handle, for a call that others may run beside; no setting does."""
        with self._settings:
            self._calls += 1
        try:
            with self._life.call() as handle:
                yield handle
        finally:
            with self._settings:
                self._calls -= 1
                self._settings.notify_all()

    def _call(self, client: Client, call: Any) -> None:
        _expect_client(client)
        error = c_void_p()
        with self._shared() as handle, client._life.call() as c:
            status = call(handle, c, error)
        check(status, error)

    def seal(
        self,
        client: Client,
        data: bytes | bytearray | memoryview,
        context: bytes | bytearray | memoryview,
    ) -> bytes:
        """Seals `data`, bound to `context`, with one *Encrypt* of `client`."""
        d, dl = buffer(data, "data")
        c, cl = _context(context)
        out = _new_buffer()
        try:
            self._call(
                client,
                lambda h, cl_, e: _lib().kmip_envelope_seal(
                    h, cl_, d, dl, c, cl, byref(out), byref(e)
                ),
            )
            return string_at(out.data, out.len) if out.data else b""
        finally:
            memset(d, 0, dl)
            _library.lib().kmip_buffer_free(byref(out))

    def open(
        self,
        client: Client,
        sealed: bytes | bytearray | memoryview,
        context: bytes | bytearray | memoryview,
    ) -> bytearray:
        """Opens `sealed`, which must have been sealed with `context`, with
        one *Decrypt* (none if its data key is in the cache). The bytearray
        returned is the caller's to erase. Raises `Integrity` if the data was
        changed, or the context or the key is another."""
        s, sl = buffer(sealed, "sealed")
        c, cl = _context(context)
        out = _new_buffer()
        try:
            self._call(
                client,
                lambda h, cl_, e: _lib().kmip_envelope_open(
                    h, cl_, s, sl, c, cl, byref(out), byref(e)
                ),
            )
            # Copied straight into the bytearray: a bytes on the way could not be erased.
            opened = bytearray(out.len)
            if out.len:
                memmove((c_char * out.len).from_buffer(opened), out.data, out.len)
            return opened
        finally:
            if out.data:
                memset(out.data, 0, out.len)
            _library.lib().kmip_buffer_free(byref(out))

    def rewrap(
        self, client: Client, sealed: bytes | bytearray | memoryview, new_key: str | Id
    ) -> bytes:
        """The same sealed data for the KMS key `new_key`: only its key part
        changes, the data is copied, and the context is not needed. Its key
        must be one this envelope accepts."""
        s, sl = buffer(sealed, "sealed")
        key = id_pointer(new_key, "new_key")
        out = _new_buffer()
        try:
            self._call(
                client,
                lambda h, cl_, e: _lib().kmip_envelope_rewrap(
                    h, cl_, s, sl, key, byref(out), byref(e)
                ),
            )
            return string_at(out.data, out.len) if out.data else b""
        finally:
            _library.lib().kmip_buffer_free(byref(out))

    def _stream(
        self,
        client: Client,
        reader: Reader,
        writer: Writer,
        context: bytes | bytearray | memoryview,
        seal: bool,
    ) -> None:
        c, cl = _context(context)
        streams = _Streams(reader, writer)
        with _STREAMS_LOCK:
            user = id(streams)
            _STREAMS[user] = streams
        try:
            name = "kmip_envelope_seal_stream" if seal else "kmip_envelope_open_stream"
            try:
                with _interrupted(streams):
                    self._call(
                        client,
                        lambda h, cl_, e: getattr(_lib(), name)(
                            h, cl_, _read, user, _write, user, c, cl, byref(e)
                        ),
                    )
            except BaseException as whole:
                if streams.failure is None:
                    raise
                # The failure of a stream may be of another call, that sent nothing.
                if (
                    isinstance(whole, KmipError)
                    and isinstance(streams.failure, KmipError)
                    and not whole.nothing_was_sent
                ):
                    streams.failure.nothing_was_sent = False
            if streams.failure is not None:
                raise streams.failure
        finally:
            with _STREAMS_LOCK:
                _STREAMS.pop(user, None)

    def seal_stream(
        self,
        client: Client,
        reader: Reader,
        writer: Writer,
        context: bytes | bytearray | memoryview,
    ) -> None:
        """Seals what `reader` gives (`read`) until its end to `writer`
        (`write`), a segment at a time. Neither is closed. What a stream
        raises, this raises."""
        self._stream(client, reader, writer, context, seal=True)

    def open_stream(
        self,
        client: Client,
        reader: Reader,
        writer: Writer,
        context: bytes | bytearray | memoryview,
    ) -> None:
        """Opens what `reader` gives to `writer`, a segment at a time.
        **Bytes are written to `writer` before the end is verified**: if
        this raises, discard everything it wrote. `open_file` does that for
        files."""
        self._stream(client, reader, writer, context, seal=False)

    def seal_file(
        self,
        client: Client,
        source: str | os.PathLike[str],
        target: str | os.PathLike[str],
        context: bytes | bytearray | memoryview,
    ) -> None:
        """Seals the file `source` into the file `target`, written beside it
        and renamed at the end: whole or not at all. If all that fails is to
        write that rename to the disk (Unix), the exception says that `target`
        was replaced."""
        self._file(client, source, target, context, seal=True)

    def open_file(
        self,
        client: Client,
        source: str | os.PathLike[str],
        target: str | os.PathLike[str],
        context: bytes | bytearray | memoryview,
    ) -> None:
        """Opens the file `source` into the file `target`, written to a new
        file beside it that only its owner may read (on Unix) and renamed
        only once the last segment is verified: a failure leaves `target` as
        it was and removes what was written, but for the one after the
        rename, whose exception says that `target` was replaced."""
        self._file(client, source, target, context, seal=False)

    def _file(
        self,
        client: Client,
        source: str | os.PathLike[str],
        target: str | os.PathLike[str],
        context: bytes | bytearray | memoryview,
        seal: bool,
    ) -> None:
        s = c_text(os.fspath(source), "source")
        t = c_text(os.fspath(target), "target")
        c, cl = _context(context)
        name = "kmip_envelope_seal_file" if seal else "kmip_envelope_open_file"
        self._call(client, lambda h, cl_, e: getattr(_lib(), name)(h, cl_, s, t, c, cl, byref(e)))

    def rewrap_file(
        self,
        client: Client,
        source: str | os.PathLike[str],
        target: str | os.PathLike[str],
        new_key: str | Id,
    ) -> None:
        """`rewrap` of the file `source` into the file `target`, which may be
        `source`: whole or not at all. An exception after the rename says that
        `target` was replaced. A `target` that is a link to another file is an
        error."""
        s = c_text(os.fspath(source), "source")
        t = c_text(os.fspath(target), "target")
        key = id_pointer(new_key, "new_key")
        self._call(
            client, lambda h, cl_, e: _lib().kmip_envelope_rewrap_file(h, cl_, s, t, key, byref(e))
        )

    def rewrap_files(self, client: Client, files: Sequence[str | os.PathLike[str]]) -> RewrapReport:
        """Moves the sealed `files` to this envelope's key, in place: what a
        rotation of the KMS key needs. A file already under it is left alone;
        any other is rewrapped, so its key must be one the envelope accepts.
        The header of each file is read, every time, so a run that was
        stopped goes on where it was when it is run again. A file that fails
        is in the report with its exception, and the others go on. A path
        given twice is done, and counted, once."""
        encoded = [c_text(os.fspath(file), "files") for file in files]
        texts = cast(
            (c_char_p * max(len(encoded), 1))(*encoded),
            _ffi.FUNCTIONS["kmip_envelope_rewrap_files"][1][2],
        )
        lib = _library.lib()
        out = c_void_p()
        try:
            self._call(
                client,
                lambda h, cl_, e: lib.kmip_envelope_rewrap_files(
                    h, cl_, texts, len(encoded), byref(out), byref(e)
                ),
            )
            failed = {}
            for index in range(lib.kmip_rewrap_report_failed_count(out)):
                lent = lib.kmip_rewrap_report_failed_error(out, index)
                path = lib.kmip_rewrap_report_failed_path(out, index).decode("utf-8", "replace")
                failed[path] = error_from(lib.kmip_error_status(lent), lent)
            return RewrapReport(
                lib.kmip_rewrap_report_rewrapped(out), lib.kmip_rewrap_report_already(out), failed
            )
        finally:
            lib.kmip_rewrap_report_free(out)

    @staticmethod
    def info(sealed: bytes | bytearray | memoryview) -> SealedInfo:
        """What `sealed` says of itself, without the KMS."""
        lib = _lib()
        s, sl = buffer(sealed, "sealed")
        out = c_void_p()
        error = c_void_p()
        check(lib.kmip_envelope_info(s, sl, byref(out), byref(error)), error)
        return _info(out)

    @staticmethod
    def info_file(path: str | os.PathLike[str]) -> SealedInfo:
        """What the sealed file `path` says of itself, without the KMS."""
        lib = _lib()
        out = c_void_p()
        error = c_void_p()
        check(
            lib.kmip_envelope_info_file(c_text(os.fspath(path), "path"), byref(out), byref(error)),
            error,
        )
        return _info(out)

    @property
    def closed(self) -> bool:
        """Whether `close` was called. From 1.3.0 on."""
        return self._life.closed

    def close(self) -> None:
        """Frees the envelope and the data keys it kept. Waits for the calls
        running."""
        self._life.close()
        if self._life.freed:
            self._finalizer.detach()

    def __enter__(self) -> Envelope:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _milliseconds(seconds: Time) -> int:
    # Under a millisecond is one, not zero, which is off.
    given = milliseconds(seconds, "seconds")
    if given < 0:
        raise ValueError("a time cannot be negative")
    return given
