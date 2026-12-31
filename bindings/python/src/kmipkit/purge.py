"""What `Client.plan_purge` says that would be done to an object, and what
`Client.purge` did."""

from __future__ import annotations

from ctypes import sizeof, string_at
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from . import _convert, _ffi
from .errors import Done, _done, _text, _texts
from .item import Item

if TYPE_CHECKING:
    from ._convert import Structure
    from ._core import Call, Id

__all__ = ["PurgeLink", "PurgePlan", "Purged"]


def _named(value: Any) -> str | Id:
    """An identifier that is there."""
    return _convert._read_id(value) or ""


@dataclass(frozen=True, kw_only=True)
class PurgeLink:
    """What an object is linked to (`PurgePlan.links`). From 2.0.0 on.

    Attributes:
        link_type: How (`LinkType`).
        object: To which object.
    """

    link_type: int
    object: str | Id


@dataclass(frozen=True, kw_only=True)
class PurgePlan:
    """What `Client.purge` would do to an object, and all that it compares
    before: what `Client.plan_purge` read. Of one moment: it is not for later,
    nor for a second time. `str(plan)` is for a person to read before saying
    yes. A copy with a field changed purges as the first. From 2.0.0 on.

    Attributes:
        kmip_version: The version of KMIP of the connection, as "3.0".
        vendor_identification: Who the server says it is, or None. With the two
            after it, what tells one server from another.
        server_name: Its *Server Name*, or None.
        server_serial_number: Its *Server Serial Number*, or None.
        unique_identifier: The object, as the server identifies it.
        object_type: Its *Object Type* (`ObjectType`).
        initial_date: When it was made: its *Initial Date*, in seconds since
            1970.
        state: Its *State* (`State`).
        names: Its names.
        cryptographic_algorithm: Its *Cryptographic Algorithm*
            (`CryptographicAlgorithm`), or None.
        cryptographic_length: Its *Cryptographic Length*, or None.
        links: What it is linked to, which stays as it is.
        reason_code: Why, as the program said it (`RevocationReasonCode`), or
            None.
        reason_message: The message of that reason, or None.
        steps: What would be asked for, in order (`Operation`).
    """

    kmip_version: str
    vendor_identification: str | None
    server_name: str | None
    server_serial_number: str | None
    unique_identifier: str | Id
    object_type: int
    initial_date: int
    state: int
    names: tuple[str, ...]
    cryptographic_algorithm: int | None
    cryptographic_length: int | None
    links: tuple[PurgeLink, ...]
    reason_code: int | None
    reason_message: str | None
    steps: tuple[int, ...]
    _text: str = field(repr=False)
    _plan: bytes = field(repr=False)

    # What `kmip_response_free` and a completion take for a response.
    _C = _ffi.kmip_purge_plan

    def __str__(self) -> str:
        return self._text

    @classmethod
    def _read(cls, c: Any) -> PurgePlan:
        return cls(
            kmip_version=_text(c.kmip_version) or "",
            vendor_identification=_text(c.vendor_identification),
            server_name=_text(c.server_name),
            server_serial_number=_text(c.server_serial_number),
            unique_identifier=_named(c.unique_identifier),
            object_type=c.object_type,
            initial_date=c.initial_date,
            state=c.state,
            names=_texts(c.names),
            cryptographic_algorithm=c.cryptographic_algorithm or None,
            cryptographic_length=c.cryptographic_length or None,
            links=tuple(
                PurgeLink(link_type=link.link_type, object=_named(link.object))
                for link in c.links.items[: c.links.count]
            ),
            reason_code=c.reason_code or None,
            reason_message=_text(c.reason_message),
            steps=tuple(c.steps.items[: c.steps.count]),
            _text=_text(c.text) or "",
            _plan=string_at(c.plan.data, c.plan.len),
        )

    def _to_c(self, keep: _convert.Keep) -> Any:
        c = _ffi.kmip_purge_plan()
        c.size = sizeof(_ffi.kmip_purge_plan)
        c.plan = keep.data(self._plan, False, "plan")
        return c


@dataclass(frozen=True, kw_only=True)
class Purged:
    """What `Client.purge` did. From 2.0.0 on.

    Attributes:
        unique_identifier: The object that was.
        done: What was done to it, in order.
        confirmed: Whether the server, asked after, says that there is no such
            object: that it no longer shows it to this client, and nothing of
            its disks.
    """

    unique_identifier: str | Id
    done: tuple[Done, ...]
    confirmed: bool

    _C = _ffi.kmip_purged

    @classmethod
    def _read(cls, c: Any) -> Purged:
        return cls(
            unique_identifier=_named(c.unique_identifier),
            done=_done(c.done),
            confirmed=c.confirmed,
        )


def _asked(
    unique_identifier: str | Id,
    reason: Item | Structure | None,
    call: Call | None,
    keep: _convert.Keep,
) -> tuple[Any, Any, Any]:
    """The object, the reason and the `kmip_call` of a plan."""
    why = None if reason is None else _convert.as_items(reason)
    if why is not None and not isinstance(why, Item):
        raise TypeError(f"reason is an Item (a Revocation Reason), not {type(reason).__name__}")
    return (
        _convert.id_pointer(unique_identifier, "unique_identifier"),
        None if why is None else keep.item(why),
        _convert.call_to_c(call, keep),
    )


def _planned(plan: PurgePlan, call: Call | None, keep: _convert.Keep) -> tuple[Any, Any]:
    """The plan and the `kmip_call` of a purge."""
    if not isinstance(plan, PurgePlan):
        raise TypeError(f"expected a PurgePlan, not {type(plan).__name__}")
    return plan._to_c(keep), _convert.call_to_c(call, keep)
