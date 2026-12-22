"""Envelope encryption (`kmipkit.Envelope`, docs/envelope.md) against the
server: data sealed here with a data key that a KMS key protects with
Encrypt and Decrypt in AES-GCM, opened again, refused when changed, and
moved to another KMS key, one message or a folder of files at once. The
library does the work: a check that does not pass says what a program that
seals data cannot do on this server.

The counterpart of verifications/rust/src/checks/envelope.rs: the same
checks, in the same order, with the same rows, variants and texts.
"""

from __future__ import annotations

import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

from kmipkit import Client, Envelope, Integrity, KmipError

from .. import kit
from ..catalogue import Area
from ..harness import Session, is_transport_failure
from ..kit import CIPHER_USAGE

AREA = Area.AGILITY

# The data the checks seal.
PLAINTEXT = b"kmipkit envelope"
# The context the data is sealed with.
CONTEXT = b"table=users;column=iban"

_T = TypeVar("_T")


class _Stop(Exception):
    """The check ends here: its failure is recorded in the session."""


def _need(value: _T | None) -> _T:
    """What a step of `kit` gave; the check ends if it failed."""
    if value is None:
        raise _Stop
    return value


def _ensure(s: Session, condition: bool, what: str) -> None:
    if not s.ensure(condition, what):
        raise _Stop


def _kms_key(s: Session) -> str:
    """An Active AES-256 key that may Encrypt and Decrypt, destroyed when the
    check ends."""
    return _need(kit.active_aes(s, 256, CIPHER_USAGE))


def _step(s: Session, step: str, call: Callable[[Client], _T]) -> _T:
    """A step of the envelope on the session's client."""
    try:
        return call(_need(s.client()))
    except KmipError as error:
        if is_transport_failure(error.kind):
            s.reconnect()
        s.fail_step(step, error)
    raise _Stop


def _seal(s: Session, envelope: Envelope) -> bytes:
    return _step(s, "Seal", lambda c: envelope.seal(c, PLAINTEXT, CONTEXT))


def _refused(s: Session, step: str, call: Callable[[Client], Any]) -> None:
    """What must be refused as not authentic, and not for another reason."""
    try:
        call(_need(s.client()))
    except Integrity:
        return
    except KmipError as error:
        if is_transport_failure(error.kind):
            s.reconnect()
        s.fail_step(step, error)
        raise _Stop from None
    s.fail_wrong(f"{step} was not refused")
    raise _Stop


def _checked(body: Callable[[Session], None]) -> Callable[[Session, Any], bool]:
    def run(s: Session, argument: Any) -> bool:
        del argument
        try:
            body(s)
        except _Stop:
            return False
        return True

    return run


def _seal_and_open(s: Session) -> None:
    with Envelope(_kms_key(s)) as envelope:
        sealed = _seal(s, envelope)
        opened = _step(s, "Open", lambda c: envelope.open(c, sealed, CONTEXT))
        _ensure(s, bytes(opened) == PLAINTEXT, "the data opened is not the data sealed")


def _changed(s: Session) -> None:
    with Envelope(_kms_key(s)) as envelope:
        sealed = bytearray(_seal(s, envelope))
        _refused(
            s, "Open with another context", lambda c: envelope.open(c, sealed, b"another context")
        )
        sealed[-1] ^= 1
        _refused(s, "Open of a changed byte", lambda c: envelope.open(c, sealed, CONTEXT))


def _rewrap(s: Session) -> None:
    first_key, second_key = _kms_key(s), _kms_key(s)
    with Envelope(first_key) as first, Envelope(second_key) as second:
        sealed = _seal(s, first)
        rewrapped = _step(s, "Rewrap", lambda c: first.rewrap(c, sealed, second_key))
        opened = _step(s, "Open with the second key", lambda c: second.open(c, rewrapped, CONTEXT))
        _ensure(
            s, bytes(opened) == PLAINTEXT, "the data opened after the rewrap is not the data sealed"
        )


def _rewrap_files(s: Session) -> None:
    """Seals three files with one key, rewraps them to another, and runs the
    rewrap again with the same journal."""
    old_key, new_key = _kms_key(s), _kms_key(s)
    with (
        tempfile.TemporaryDirectory() as folder,
        Envelope(old_key) as first,
        Envelope(new_key).accept(old_key) as moving,
    ):
        files = [Path(folder, f"{index}.sealed") for index in range(3)]
        for file in files:
            file.write_bytes(_seal(s, first))
        journal = Path(folder, "journal.txt")
        report = _step(s, "Rewrap the files", lambda c: moving.rewrap_files(c, files, journal))
        if report.failed:
            path, error = next(iter(report.failed.items()))
            s.fail_wrong(f"{len(report.failed)} of the files failed, {path}: {error}")
            raise _Stop
        _ensure(
            s,
            report.rewrapped == len(files),
            f"{report.rewrapped} files rewrapped of {len(files)}",
        )
        again = _step(s, "Rewrap the files again", lambda c: moving.rewrap_files(c, files, journal))
        _ensure(
            s,
            again.rewrapped == 0 and not again.failed,
            f"the second run rewrapped {again.rewrapped} files and failed {len(again.failed)}",
        )
        sealed = files[0].read_bytes()
        opened = _step(s, "Open with the new key", lambda c: moving.open(c, sealed, CONTEXT))
        _ensure(
            s, bytes(opened) == PLAINTEXT, "a file opened after the rewrap is not the data sealed"
        )


def run(s: Session) -> None:
    s.check(
        AREA,
        "Envelope: seal and open",
        "an Active AES-256 key",
        "Create; Activate; Encrypt (the data key, AES-GCM); Decrypt",
        _checked(_seal_and_open),
    )
    s.check(
        AREA,
        "Envelope: a changed byte or another context is refused",
        "an Active AES-256 key",
        "Create; Activate; Encrypt; Decrypt (twice)",
        _checked(_changed),
    )
    s.check(
        AREA,
        "Envelope: rewrap to another key",
        "two Active AES-256 keys",
        "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt",
        _checked(_rewrap),
    )
    s.check(
        AREA,
        "Envelope: rewrap of files, resumable with its journal",
        "three files sealed with one Active AES-256 key, moved to another",
        "Create; Activate (two keys); Encrypt (three files); Decrypt and Encrypt (each file); "
        "Decrypt",
        _checked(_rewrap_files),
    )
