"""Envelope encryption (`kmipkit.Envelope`, docs/envelope.md) against the
server: data sealed here with a data key that a KMS key protects with
Encrypt and Decrypt in AES-GCM, opened again, refused when changed, and
moved to another KMS key, one message or a folder of files at once. The
library does the work: a check that does not pass says what a program that
seals data cannot do on this server.

The counterpart of verifications/runners/rust/src/checks/envelope.rs: the same
checks, in the same order, with the same rows, variants and texts.
"""

from __future__ import annotations

import filecmp
import io
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

from kmipkit import Client, Envelope, Integrity, Item, KmipError, Send, Verdict
from kmipkit.constants import Operation, Tag
from kmipkit.envelope import Reader, Writer

from .. import kit, local
from ..catalogue import Area
from ..harness import Session, is_transport_failure
from ..kit import CIPHER_USAGE
from ..options import number

AREA = Area.ENVELOPE

# What the server has to have for any of it.
NEEDS = ("Encrypt", "Decrypt")

# The data the checks seal.
PLAINTEXT = b"kmipkit envelope"
# The context the data is sealed with.
CONTEXT = b"table=users;column=iban"

_T = TypeVar("_T")


class Stop(Exception):
    """The check ends here: its failure is recorded in the session."""


def need(value: _T | None) -> _T:
    """What a step of `kit` gave; the check ends if it failed."""
    if value is None:
        raise Stop
    return value


def ensure(s: Session, condition: bool, what: str) -> None:
    if not s.ensure(condition, what):
        raise Stop


def kms_key(s: Session) -> str:
    """An Active AES-256 key that may Encrypt and Decrypt, destroyed when the
    check ends."""
    return need(kit.active_aes(s, 256, CIPHER_USAGE))


def step(s: Session, name: str, call: Callable[[Client], _T]) -> _T:
    """A step of the envelope on the session's client."""
    try:
        return call(need(s.client()))
    except KmipError as error:
        if is_transport_failure(error.kind):
            s.reconnect()
        s.fail_step(name, error)
    raise Stop


def _seal(s: Session, envelope: Envelope) -> bytes:
    return step(s, "Seal", lambda c: envelope.seal(c, PLAINTEXT, CONTEXT))


def refused(s: Session, step: str, call: Callable[[Client], Any]) -> None:
    """What must be refused as not authentic, and not for another reason."""
    try:
        call(need(s.client()))
    except Integrity:
        return
    except KmipError as error:
        if is_transport_failure(error.kind):
            s.reconnect()
        s.fail_step(step, error)
        raise Stop from None
    s.fail_wrong(f"{step} was not refused")
    raise Stop


def checked(body: Callable[[Session], None]) -> Callable[[Session, Any], bool]:
    def run(s: Session, argument: Any) -> bool:
        del argument
        try:
            body(s)
        except Stop:
            return False
        return True

    return run


def _seal_and_open(s: Session) -> None:
    with Envelope(kms_key(s)) as envelope:
        sealed = _seal(s, envelope)
        opened = step(s, "Open", lambda c: envelope.open(c, sealed, CONTEXT))
        ensure(s, bytes(opened) == PLAINTEXT, "the data opened is not the data sealed")


def _changed(s: Session) -> None:
    with Envelope(kms_key(s)) as envelope:
        sealed = bytearray(_seal(s, envelope))
        refused(
            s, "Open with another context", lambda c: envelope.open(c, sealed, b"another context")
        )
        sealed[-1] ^= 1
        refused(s, "Open of a changed byte", lambda c: envelope.open(c, sealed, CONTEXT))


def _rewrap(s: Session) -> None:
    first_key, second_key = kms_key(s), kms_key(s)
    with Envelope(first_key) as first, Envelope(second_key) as second:
        sealed = _seal(s, first)
        rewrapped = step(s, "Rewrap", lambda c: first.rewrap(c, sealed, second_key))
        opened = step(s, "Open with the second key", lambda c: second.open(c, rewrapped, CONTEXT))
        ensure(
            s, bytes(opened) == PLAINTEXT, "the data opened after the rewrap is not the data sealed"
        )


def _rewrap_files(s: Session) -> None:
    """Seals three files with one key, rewraps them to another, and runs the
    rewrap again."""
    old_key, new_key = kms_key(s), kms_key(s)
    with (
        tempfile.TemporaryDirectory() as folder,
        Envelope(old_key) as first,
        Envelope(new_key).accept(old_key) as moving,
    ):
        files = [Path(folder, f"{index}.sealed") for index in range(3)]
        for file in files:
            file.write_bytes(_seal(s, first))
        report = step(s, "Rewrap the files", lambda c: moving.rewrap_files(c, files))
        if report.failed:
            path, error = next(iter(report.failed.items()))
            s.fail_wrong(f"{len(report.failed)} of the files failed, {path}: {error}")
            raise Stop
        ensure(
            s,
            report.rewrapped == len(files),
            f"{report.rewrapped} files rewrapped of {len(files)}",
        )
        again = step(s, "Rewrap the files again", lambda c: moving.rewrap_files(c, files))
        ensure(
            s,
            again.rewrapped == 0 and not again.failed,
            f"the second run rewrapped {again.rewrapped} files and failed {len(again.failed)}",
        )
        sealed = files[0].read_bytes()
        with Envelope(new_key) as only_new:
            opened = step(s, "Open with the new key", lambda c: only_new.open(c, sealed, CONTEXT))
        ensure(
            s, bytes(opened) == PLAINTEXT, "a file opened after the rewrap is not the data sealed"
        )


def _two_suites(s: Session) -> None:
    key = kms_key(s)
    for suite, takes in ((1, 16), (2, 28)):
        with Envelope(key).suite(suite) as envelope, Envelope(key) as other:
            sealed = _seal(s, envelope)
            info = Envelope.info(sealed)
            # The tag of its only segment and, in the suite 2, the nonce.
            more = info.sealed_size - info.header_size - info.plaintext_size
            ensure(
                s,
                more == takes,
                f"the suite {suite} takes {more} bytes in a segment, not {takes}",
            )
            # Who opens does not say which: the data does.
            opened = step(s, "Open", lambda c: other.open(c, sealed, CONTEXT))  # noqa: B023
            ensure(
                s,
                bytes(opened) == PLAINTEXT,
                f"what was sealed with the suite {suite} is not what was opened",
            )


def _data_key_again(s: Session) -> None:
    """A data key for more than one message."""
    with Envelope(kms_key(s)).reuse_data_key(5, 60) as envelope:
        encrypts = 0

        def counts(message: Item) -> Verdict:
            nonlocal encrypts
            for item in message.children(Tag.BATCH_ITEM):
                operation = item.child(Tag.OPERATION)
                encrypts += (
                    operation is not None and operation.get_enumeration() == Operation.ENCRYPT
                )
            return Send()

        need(s.client()).set_request_hook(counts)
        try:
            sealed = [_seal(s, envelope) for _ in range(5)]
        finally:
            # The connection has the hook: no other check has to inherit it.
            s.reconnect()
        ensure(
            s,
            encrypts == 1,
            f"5 messages asked the server to encrypt {encrypts} data keys, not 1",
        )
        for one in sealed:
            opened = step(s, "Open", lambda c: envelope.open(c, one, CONTEXT))  # noqa: B023
            ensure(s, bytes(opened) == PLAINTEXT, "a message is not what was sealed")


# ---- Streams that give or take what they want ------------------------------


def _data(size: int) -> bytes:
    """The bytes 0, 1, 2... 255, 0..."""
    return (bytes(range(256)) * (size // 256 + 1))[:size]


class _Pieces:
    """Gives at most `most` bytes in each read."""

    def __init__(self, data: bytes, most: int) -> None:
        self._left = data
        self._most = most

    def read(self, size: int = -1, /) -> bytes:
        most = self._most if size < 0 else min(size, self._most)
        piece, self._left = self._left[:most], self._left[most:]
        return piece


class _Parts:
    """Takes at most 1000 bytes of what it is given."""

    def __init__(self) -> None:
        self.taken = bytearray()

    def write(self, data: bytes, /) -> int:
        self.taken += data[:1000]
        return len(data[:1000])


class _Fails:
    """Takes, or gives, 1000 bytes and then fails."""

    def __init__(self, words: str) -> None:
        self._left = 1000
        self._words = words

    def _next(self, wanted: int) -> int:
        if self._left == 0:
            raise OSError(self._words)
        taken = min(wanted, self._left)
        self._left -= taken
        return taken

    def write(self, data: bytes, /) -> int:
        return self._next(len(data))

    def read(self, size: int = -1, /) -> bytes:
        return bytes(self._next(size if size >= 0 else self._left))


class _Clears:
    """Forgets the data keys of the envelope that writes to it."""

    def __init__(self, envelope: Envelope) -> None:
        self._envelope = envelope
        self.taken = bytearray()

    def write(self, data: bytes, /) -> int:
        self._envelope.clear_data_keys()
        self.taken += data
        return len(data)


def _says(s: Session, call: Callable[[Client], Any], words: str) -> None:
    """A failure that has to have these words, in it or in its cause."""
    client = need(s.client())
    try:
        call(client)
    except Exception as failed:  # noqa: BLE001 - whose it is, is what is looked at
        if isinstance(failed, KmipError) and is_transport_failure(failed.kind):
            s.reconnect()
        said = str(failed)
        cause = failed.__cause__
        while cause is not None:
            said += f": {cause}"
            cause = cause.__cause__
        ensure(s, words in said, f'the error does not say "{words}": {said}')
        return
    s.fail_wrong(f'it did not fail with "{words}"')
    raise Stop


def _in_pieces(s: Session) -> None:
    key = kms_key(s)
    for row in local.common_data("envelope_streams_in_pieces"):
        segment, size, most = (int(field) for field in row[:3])
        context = local.unhex(row[3])
        plain = _data(size)
        sealed, opened = io.BytesIO(), io.BytesIO()
        with Envelope(key).segment_size(segment) as envelope:
            _seal_stream(s, envelope, _Pieces(plain, most), sealed, context)
            _open_stream(s, envelope, _Pieces(sealed.getvalue(), most), opened, context)
            ensure(s, opened.getvalue() == plain, f"{row}: what was opened is not what was sealed")
            info = Envelope.info(sealed.getvalue())
            ensure(
                s,
                (info.segment_size, info.plaintext_size) == (segment, size),
                f"{row}: the header says others",
            )
            _refused_with(s, envelope, sealed.getvalue(), context + b"\0")


def _seal_stream(
    s: Session, envelope: Envelope, source: Reader, target: Writer, context: bytes = b""
) -> None:
    step(s, "Seal", lambda c: envelope.seal_stream(c, source, target, context))


def _open_stream(
    s: Session, envelope: Envelope, source: Reader, target: Writer, context: bytes = b""
) -> None:
    step(s, "Open", lambda c: envelope.open_stream(c, source, target, context))


def _refused_with(s: Session, envelope: Envelope, sealed: bytes, context: bytes) -> None:
    refused(s, "Open with a byte more of context", lambda c: envelope.open(c, sealed, context))


def _written_in_parts(s: Session) -> None:
    plain = _data(100_000)
    sealed, opened = _Parts(), _Parts()
    with Envelope(kms_key(s)) as envelope:
        _seal_stream(s, envelope, io.BytesIO(plain), sealed)
        _open_stream(s, envelope, io.BytesIO(sealed.taken), opened)
    ensure(s, opened.taken == plain, "what was opened is not what was sealed")


def _writer_fails(s: Session) -> None:
    words = "the disk is full"
    with Envelope(kms_key(s)) as envelope:
        source = io.BytesIO(_data(100_000))
        _says(s, lambda c: envelope.seal_stream(c, source, _Fails(words), b""), words)


def _reader_fails(s: Session) -> None:
    words = "the line was cut"
    with Envelope(kms_key(s)) as envelope:
        _says(s, lambda c: envelope.seal_stream(c, _Fails(words), io.BytesIO(), b""), words)


def _cleared(s: Session) -> None:
    plain = _data(1000)
    with Envelope(kms_key(s)).reuse_data_key(10, 60) as envelope:
        target = _Clears(envelope)
        _seal_stream(s, envelope, io.BytesIO(plain), target)
        opened = step(s, "Open", lambda c: envelope.open(c, target.taken, b""))
        ensure(s, bytes(opened) == plain, "what was opened is not what was sealed")


# ---- Files -------------------------------------------------------------------


def _large_file(s: Session) -> None:
    with Envelope(kms_key(s)) as envelope, tempfile.TemporaryDirectory() as folder:
        plain, sealed, opened, none = (
            Path(folder, name) for name in ("plain", "sealed", "opened", "none")
        )
        # Up to 1 GiB, so not in memory.
        left = number("file-size", 5 * 1024 * 1024 + 1)
        piece = _data(1 << 16)
        with plain.open("wb") as file:
            while left > 0:
                left -= file.write(piece[:left])
        step(s, "Seal", lambda c: envelope.seal_file(c, plain, sealed, b"a file"))
        step(s, "Open", lambda c: envelope.open_file(c, sealed, opened, b"a file"))
        ensure(
            s,
            filecmp.cmp(plain, opened, shallow=False),
            "the file that was opened is not the one that was sealed",
        )
        refused(
            s,
            "Open with another context",
            lambda c: envelope.open_file(c, sealed, none, b"another"),
        )
        ensure(s, not none.exists(), "a file that does not open was left")


def _same_file_twice(s: Session) -> None:
    old, new = kms_key(s), kms_key(s)
    with (
        tempfile.TemporaryDirectory() as folder,
        Envelope(old) as before,
        Envelope(new).accept(old) as moving,
    ):
        sealed, broken = Path(folder, "sealed"), Path(folder, "broken")
        sealed.write_bytes(_seal(s, before))
        broken.write_bytes(b"no sealed data")
        report = step(
            s,
            "Rewrap the files",
            lambda c: moving.rewrap_files(c, [sealed, broken, sealed, broken]),
        )
        counts = (report.rewrapped, report.already, len(report.failed))
        ensure(
            s,
            counts == (1, 0, 1),
            f"rewrapped, already and failed are {counts}, not (1, 0, 1)",
        )


def run(s: Session) -> None:
    # [data-envelope/seal-and-open]
    # What is sealed with a new data key, which a key of the KMS encrypts, is opened again.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Encrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <IVLength type="Integer" value="96"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    #     <AuthenticatedEncryptionAdditionalData type="ByteString"
    #         value="4B4B45560101000000010000"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Envelope: seal and open",
        "an Active AES-256 key",
        "Create; Activate; Encrypt (the data key, AES-GCM); Decrypt",
        checked(_seal_and_open),
        needs=NEEDS,
    )
    # [data-envelope/a-changed-byte-or-another-context]
    # Sealed data are refused if one byte changes, or if they are opened for something else than
    # they were sealed for.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Decrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <IVLength type="Integer" value="96"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    #     <AuthenticatedEncryptionAdditionalData type="ByteString"
    #         value="4B4B45560101000000010000"/>
    #     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Envelope: a changed byte or another context is refused",
        "an Active AES-256 key",
        "Create; Activate; Encrypt; Decrypt (twice)",
        checked(_changed),
        needs=NEEDS,
    )
    # [data-envelope/rewrap-to-another-key]
    # The data key goes to another key of the KMS, and the data are opened with it without being
    # encrypted again.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Encrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <IVLength type="Integer" value="96"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    #     <AuthenticatedEncryptionAdditionalData type="ByteString"
    #         value="4B4B45560101000000010000"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Envelope: rewrap to another key",
        "two Active AES-256 keys",
        "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt",
        checked(_rewrap),
        needs=NEEDS,
    )
    # [data-envelope/rewrap-of-files-resumable]
    # Files that are moved to another key of the KMS, and a run that was stopped goes on where it
    # was.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Decrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <IVLength type="Integer" value="96"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    #     <AuthenticatedEncryptionAdditionalData type="ByteString"
    #         value="4B4B45560101000000010000"/>
    #     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Envelope: rewrap of files, resumable",
        "three files sealed with one Active AES-256 key, moved to another",
        "Create; Activate (two keys); Encrypt (three files); Decrypt and Encrypt (each file); "
        "Decrypt",
        checked(_rewrap_files),
        needs=NEEDS,
    )
    # [data-envelope/the-two-suites]
    # Both formats of sealed data are opened, and each has the size that is documented.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Encrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <IVLength type="Integer" value="96"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    #     <AuthenticatedEncryptionAdditionalData type="ByteString"
    #         value="4B4B45560101000000010000"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Envelope: the two suites",
        "an Active AES-256 key",
        "Create; Activate; Encrypt and Decrypt (for each suite)",
        checked(_two_suites),
        needs=NEEDS,
    )
    # [data-envelope/a-data-key-used-again]
    # Five messages with one data key ask the KMS to encrypt once, and the five are opened.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Encrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <IVLength type="Integer" value="96"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    #     <AuthenticatedEncryptionAdditionalData type="ByteString"
    #         value="4B4B45560101000000010000"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Envelope: a data key used again",
        "5 messages with one data key",
        "Create; Activate; Encrypt (one data key); Decrypt (5 times)",
        checked(_data_key_again),
        needs=NEEDS,
    )
    # [data-envelope/streams-read-in-pieces]
    # A stream of any size, read in pieces of any length, is opened as it was, and is refused in
    # another context.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Encrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <IVLength type="Integer" value="96"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    #     <AuthenticatedEncryptionAdditionalData type="ByteString"
    #         value="4B4B45560101000000000010"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Envelope: streams read in pieces",
        "the 11 sizes of the common test",
        "Create; Activate; Encrypt; Decrypt (for each size)",
        checked(_in_pieces),
        needs=NEEDS,
    )
    # [data-envelope/a-writer-that-takes-a-part-each-time]
    # A destination that takes a part of what it is given each time has it all at the end.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Encrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <IVLength type="Integer" value="96"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    #     <AuthenticatedEncryptionAdditionalData type="ByteString"
    #         value="4B4B45560101000000010000"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Envelope: a writer that takes a part each time",
        "100000 bytes, 1000 at most each time",
        "Create; Activate; Encrypt; Decrypt",
        checked(_written_in_parts),
        needs=NEEDS,
    )
    # [data-envelope/a-writer-that-fails]
    # When the destination fails, the program has its error, and not one of the library.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Encrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <IVLength type="Integer" value="96"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    #     <AuthenticatedEncryptionAdditionalData type="ByteString"
    #         value="4B4B45560101000000010000"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Envelope: a writer that fails",
        "after 1000 bytes of 100000",
        "Create; Activate; Encrypt",
        checked(_writer_fails),
        needs=NEEDS,
    )
    # [data-envelope/a-reader-that-fails]
    # When the source fails, the program has its error, and not one of the library.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Encrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <IVLength type="Integer" value="96"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    #     <AuthenticatedEncryptionAdditionalData type="ByteString"
    #         value="4B4B45560101000000010000"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Envelope: a reader that fails",
        "after 1000 bytes",
        "Create; Activate; Encrypt",
        checked(_reader_fails),
        needs=NEEDS,
    )
    # [data-envelope/data-keys-forgotten-in-the-middle]
    # A stream that began goes on though the program tells the envelope to forget its data keys.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Encrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <IVLength type="Integer" value="96"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    #     <AuthenticatedEncryptionAdditionalData type="ByteString"
    #         value="4B4B45560101000000010000"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Envelope: data keys forgotten in the middle of a stream",
        "a writer that forgets them each time",
        "Create; Activate; Encrypt; Decrypt",
        checked(_cleared),
        needs=NEEDS,
    )
    # [data-envelope/a-large-file]
    # A file of --file-size bytes is sealed and opened in pieces, the same. In another context it is
    # refused, and nothing is left of it.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Encrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <IVLength type="Integer" value="96"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    #     <AuthenticatedEncryptionAdditionalData type="ByteString"
    #         value="4B4B45560101000000010000"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Envelope: a large file",
        "of --file-size bytes",
        "Create; Activate; Encrypt; Decrypt (twice)",
        checked(_large_file),
        needs=NEEDS,
    )
    # [data-envelope/the-same-file-twice-in-a-rewrap]
    # A file that is named twice is moved once, and one that is no sealed data is told as a failure
    # each time.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Decrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <IVLength type="Integer" value="96"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    #     <AuthenticatedEncryptionAdditionalData type="ByteString"
    #         value="4B4B45560101000000010000"/>
    #     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Envelope: the same file twice in a rewrap",
        "with a file that is no sealed data, twice",
        "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key)",
        checked(_same_file_twice),
        needs=NEEDS,
    )
