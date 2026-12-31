"""Moving the keys and other objects of a KMIP server to another, with their
attributes, state and links: a rehearsal, a run that goes on after a stop, and
a report with the old and the new identifier of each. From 1.3.0 on (of the
package and of the library).

docs/transfer.md has what is moved, what each way loses, how to put the
wrapping key in both servers and what does not work. It is not
`kmipkit_agility`'s migration, which moves data to a new key in one server.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from contextlib import nullcontext
from ctypes import byref, c_char_p, c_void_p, cast, sizeof
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, TypeVar

from . import _ffi, _library
from ._convert import _sequence
from ._life import received, taken
from ._values import flag, text
from .client import Client, _expect_client
from .constants import TransferMaterial, TransferOutcome, TransferWay
from .errors import check

__all__ = ["TransferReport", "TransferredObject", "run"]

_E = TypeVar("_E", bound=IntEnum)


@dataclass(frozen=True)
class TransferredObject:
    """What became of an object of the source.

    Attributes:
        source_id: Its *Unique Identifier* in the source; empty if it has a
            zero byte, and `reason` says so.
        target_id: That in the target, or None if it is not there, or if it
            has a zero byte, and `reason` says so.
        object_type: Its *Object Type*, by its name in KMIP; None if the
            source did not say.
        name: Its first *Name*, or None.
        outcome: What happened to it (`TransferOutcome`; a number this package
            does not know stays a number, as in the two after `reason`).
        reason: Why it was not moved, or differs; None otherwise.
        way: How it is made in the target; None if it did not get there.
        material: How its material travels; None if it did not get there.
        lost: What the target does not have of it, each with its reason.
        compared: What both servers say the same of. Only `Digest` and `Use`
            say that it is the same key.
        not_compared: What could not be compared, and why.
    """

    source_id: str
    target_id: str | None
    object_type: str | None
    name: str | None
    outcome: TransferOutcome | int
    reason: str | None
    way: TransferWay | int | None
    material: TransferMaterial | int | None
    lost: tuple[str, ...]
    compared: tuple[str, ...]
    not_compared: tuple[str, ...]


@dataclass(frozen=True)
class TransferReport:
    """What `run` did.

    Attributes:
        complete: Whether the run got to its end, every object is in the
            target (or would be, in a rehearsal) and the servers say nothing
            different of any. What was lost on the way, and what could not be
            compared, is in each object.
        stopped: Why the run stopped before its end, or None if it did not. A
            connection that was lost or a journal that could not be written,
            and then run it again; a source that gave in clear a key it was
            asked for wrapped, or that does not list all of its objects.
        dry_run: Whether it was a rehearsal.
        source: The name the source was given.
        notes: What there is to say of the run as a whole.
        objects: Each object, in the order they were moved.
        text: The report for people.
        json: The report as one JSON document.
        csv: The table of identifiers,
            `source_id,target_id,object_type,name,outcome`, with a line for
            each object that is in the target, but for one with a zero byte
            in an identifier. What a spreadsheet would run as a formula has
            a `'` before it.
    """

    complete: bool
    stopped: str | None
    dry_run: bool
    source: str
    notes: tuple[str, ...]
    objects: tuple[TransferredObject, ...]
    text: str
    json: str
    csv: str


def run(
    source: Client,
    target: Client,
    source_name: str,
    journal: str | os.PathLike[str],
    *,
    dry_run: bool = False,
    everything: bool = False,
    only: Sequence[str] | None = None,
    wrapping_key: tuple[str, str] | None = None,
    allow_clear_material: bool = False,
    register_only: bool = False,
    check_use: bool = False,
) -> TransferReport:
    """Moves the objects of the server of `source` to that of `target`.
    Nothing is written in the source. Neither client answers another thread
    meanwhile, and Ctrl-C is not seen until the end.

    An object that cannot be moved is in the report with its reason, and the
    others go on; so is a connection that is lost once it has begun
    (`TransferReport.stopped`).

    Args:
        source: A client of the server that has the objects.
        target: A client of the server that will have them.
        source_name: A name for the source, that you choose and keep: 1 to 64
            letters, digits, `-`, `_` or `.`. Every object that is made has it
            in an *Alternative Name*, by which a later run knows it.
        journal: A file with what was done, by identifiers and with no key:
            the same one to run it again after a stop. It is made if it does
            not exist.
        dry_run: A rehearsal: asks both servers and says what would happen to
            each object. Nothing is written in either, nor is the journal
            written.
        everything: All that `source` can see. Either this or `only` has to be
            given, and not both. From 2.0.0 on.
        only: Only these objects, by their *Unique Identifier* in the source;
            an empty list moves none.
        wrapping_key: The key that wraps the others on the way, an AES key
            Active in both servers: its identifier in the source and that in
            the target.
        allow_clear_material: Lets secret material pass in clear through the
            memory of this process, where it cannot go wrapped. Without it,
            such an object is not moved.
        register_only: Uses *Register* also if the target has *Import*.
        check_use: Uses each key: the target encrypts or signs, and the
            key of the source decrypts or verifies.

    Raises:
        InvalidArgument: Both clients are the same one, or neither `everything`
            nor `only` is given, or both are.
        ConfigurationError: The name, the journal or the wrapping key cannot
            be used, or the target makes no objects. Nothing was made.
        KmipError: Any other, of listing the source.

        report = transfer.run(old, new, "old-kms", "old-kms.journal", everything=True, dry_run=True)
        print(report.text)
    """
    lib = _library.lib()
    _expect_client(source)
    _expect_client(target)
    name = text(source_name, "source_name")
    file = text(os.fspath(journal), "journal")
    options = _ffi.kmip_transfer_options()
    options.size = sizeof(options)
    options.dry_run = flag(dry_run, "dry_run")
    options.everything = flag(everything, "everything")
    options.allow_clear_material = flag(allow_clear_material, "allow_clear_material")
    options.register_only = flag(register_only, "register_only")
    options.check_use = flag(check_use, "check_use")
    if wrapping_key is not None:
        in_source, in_target = _sequence(wrapping_key, "wrapping_key")
        options.wrapping_key_in_source = text(in_source, "wrapping_key")
        options.wrapping_key_in_target = text(in_target, "wrapping_key")
    if only is not None:
        ids = [text(one, "only") for one in _sequence(only, "only")]
        # With no items it is still an array: none of them, not all of them.
        items = (c_char_p * max(len(ids), 1))(*ids)
        options.only.items = cast(items, type(options.only.items))
        options.only.count = len(ids)

    error = c_void_p()
    # Before either is held: waiting for the other here could be waiting for a
    # transfer that waits for the call this one is in.
    if source._life.here or target._life.here:
        raise RuntimeError(
            "the client is already in a call on this thread: a function "
            "it calls (trace, request hook, transport, handler) cannot use it"
        )
    # Always in the same order, or two transfers in opposite directions would
    # wait for each other. The same client twice is for the library to refuse.
    first, second = sorted((source, target), key=id)
    with received(lib.kmip_transfer_report_free) as report:
        with (
            first._life.call() as f,
            nullcontext(f) if second is first else second._life.call() as s,
        ):
            from_, to = (f, s) if first is source else (s, f)
            status = lib.kmip_transfer(
                from_, to, name, file, byref(options), byref(report), byref(error)
            )
        check(status, error)
        made = _report(lib, report)
        lib.kmip_transfer_report_free(taken(report))
    return made


def _text(value: bytes | None) -> str | None:
    return None if value is None else value.decode("utf-8")


def _texts(value: Any) -> tuple[str, ...]:
    return tuple(value.items[i].decode("utf-8") for i in range(value.count))


def _report(lib: Any, report: c_void_p) -> TransferReport:
    return TransferReport(
        complete=lib.kmip_transfer_report_complete(report),
        stopped=_text(lib.kmip_transfer_report_stopped(report)),
        dry_run=lib.kmip_transfer_report_dry_run(report),
        source=lib.kmip_transfer_report_source(report).decode("utf-8"),
        notes=tuple(
            lib.kmip_transfer_report_note(report, i).decode("utf-8")
            for i in range(lib.kmip_transfer_report_note_count(report))
        ),
        objects=tuple(
            _object(lib.kmip_transfer_report_object(report, i).contents)
            for i in range(lib.kmip_transfer_report_object_count(report))
        ),
        text=lib.kmip_transfer_report_text(report).decode("utf-8"),
        json=lib.kmip_transfer_report_json(report).decode("utf-8"),
        csv=lib.kmip_transfer_report_csv(report).decode("utf-8"),
    )


def _known(kind: type[_E], value: int) -> _E | int:
    """A number of a newer library stays a number: the report is not lost."""
    try:
        return kind(value)
    except ValueError:
        return value


def _object(c: Any) -> TransferredObject:
    return TransferredObject(
        source_id=_text(c.source_id) or "",
        target_id=_text(c.target_id),
        object_type=_text(c.object_type),
        name=_text(c.name),
        outcome=_known(TransferOutcome, c.outcome),
        reason=_text(c.reason),
        way=_known(TransferWay, c.way) if c.way else None,
        material=_known(TransferMaterial, c.material) if c.material else None,
        lost=_texts(c.lost),
        compared=_texts(c.compared),
        not_compared=_texts(c.not_compared),
    )
