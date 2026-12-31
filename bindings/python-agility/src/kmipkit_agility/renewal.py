"""The certificates of a server: which end soon, and their renewal
(docs/certificates.md). They need no `Guard`. From 1.3.0 on."""

from __future__ import annotations

import json
from ctypes import byref, c_uint32, pointer, sizeof
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from kmipkit import Client, Id, Item
from kmipkit.aio import AsyncPool
from kmipkit.constants import State, Tag, Version

from . import _ffi
from ._ffi import identifier, lib
from ._owned import bare, made, named, whole
from .migration import keeping, lent
from .rotation import (
    Now,
    RotationProblem,
    Sender,
    identifier_in,
    inventory_options,
    now,
    problems_of,
    run_steps,
    state_of,
)
from .steps import Steps

#: What is added to the name of a certificate while `renew_certificate` has a
#: *Certify* make the new one.
RENEWING_SUFFIX = "-renewing"

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


@dataclass(frozen=True)
class InventoryCertificate:
    """A certificate of a server: its attributes, and what its X.509 value
    says. What is not known is None. Its texts come from the server: escape
    them before a terminal sees them.

    `names` is empty in one that was renewed; `alternative_names` are its
    *Subject Alternative Names*, `DNS:web.example.com`; `serial_number` is in
    hexadecimal; `not_after` is the date in the certificate, not the
    *Deactivation Date* of the object; `public_key` and `replaced_by` are
    identifiers, each, as `unique_identifier`, as the server wrote it: an
    `Id.reference` if as a *Reference* of KMIP 3.0. `expiring` says whether
    it ends within the time asked, or has ended: False if it is not in use,
    and None if it is not known, which is not a no; `error`, why it, or its
    *State*, could not be read. `signature_algorithm` is what it was signed
    with, by its name in OpenSSL
    (`sha256WithRSAEncryption`); `key_algorithm`, that of its public key, by
    its name in KMIP (`RSA`, `EC`); `key_length`, the bits of an RSA, a DSA or
    an EC key (from 1.4.0 on)."""

    unique_identifier: str | Id
    names: list[str]
    state: State | int | None
    subject: str | None
    alternative_names: list[str]
    issuer: str | None
    serial_number: str | None
    not_before: datetime | None
    not_after: datetime | None
    public_key: str | Id | None
    replaced_by: str | Id | None
    expiring: bool | None
    error: str | None
    #: Not compared, nor the two after it: they follow from the certificate.
    signature_algorithm: str | None = field(default=None, compare=False)
    key_algorithm: str | None = field(default=None, compare=False)
    key_length: int | None = field(default=None, compare=False)


@dataclass(frozen=True)
class CertificateInventory:
    """The `certificates` a client sees; not `complete` if the server did not
    give every certificate it says it has. `json` is the library's JSON of it
    as it was read (from 1.4.0 on); `Inventory.cbom` writes the `certificates`
    there are now."""

    certificates: list[InventoryCertificate]
    complete: bool
    #: Not compared nor shown: it says the same as the other two again.
    json: str | None = field(default=None, compare=False, repr=False)


@dataclass(frozen=True)
class Renewed:
    """What `renew_certificate` did: the server has the new certificate,
    `created`, whatever the `problems` are, and keeps the one `replaced`. Look
    at the problems, empty if all is as it should be, before you install the
    new one."""

    created: InventoryCertificate
    replaced: InventoryCertificate
    problems: list[RotationProblem]


def certificates(
    client: Client,
    within: timedelta,
    page_size: int = 500,
    *,
    time_limit: timedelta | None = None,
) -> CertificateInventory:
    """The certificates `client` sees, and which end `within` that time or
    have ended (`InventoryCertificate.expiring`).

    It only reads: a *Locate* for each page of `page_size` certificates, then
    two requests for each one, whose dates are read from the certificate
    itself. It fails only if they cannot be listed: one that cannot be read
    has its `error`, and an `expiring` of None, of which a program that warns
    has to warn too.

    `time_limit`: how long it may take in all (None or
    zero: an hour; negative: for as long as it takes). If the server has not
    ended its list by then, it fails; if it has, those left have their `error`
    (from 1.6.0 on)."""
    return now(_certificates(Now(client), within, page_size, time_limit))


async def certificates_async(
    pool: AsyncPool,
    within: timedelta,
    page_size: int = 500,
    *,
    time_limit: timedelta | None = None,
) -> CertificateInventory:
    """`certificates` over the connections of `pool`, without blocking the event loop."""
    return await _certificates(pool, within, page_size, time_limit)


def certificates_steps(
    version: Version,
    within: timedelta,
    page_size: int = 500,
    *,
    time_limit: timedelta | None = None,
) -> Steps[CertificateInventory]:
    """`certificates` a request at a time, which the program sends with a client of
    KMIP `version`. From 1.6.0 on."""
    return Steps(version, lambda by: _certificates(by, within, page_size, time_limit))


async def _certificates(
    client: Sender, within: timedelta, page_size: int, time_limit: timedelta | None
) -> CertificateInventory:
    seconds = whole(within // timedelta(seconds=1), "within", 64)
    options = inventory_options(page_size, time_limit)
    start = lib().kmip_agility_certificates_start_with
    done = await run_steps(
        client, lambda _, version: made(start, seconds, byref(options), version), None
    )
    answer = done.answer
    return CertificateInventory(
        [_certificate(one) for one in answer["certificates"]],
        answer["complete"],
        json.dumps(answer),
    )


def renew_certificate(
    client: Client,
    certificate: str | Id,
    *,
    offset: int | None = None,
    public_key: str | Id | None = None,
    certificate_request: bytes | None = None,
    attributes: list[Item] | None = None,
) -> Renewed:
    """Renews a certificate: the server issues another for the same subject,
    by *Re-certify* or, for another key, by *Certify*, and its names move to
    it. The old one is neither revoked nor destroyed.

    `offset`: after how many seconds the new one is *Active* in the server;
    None for at once. `public_key`: that of a new pair in the server, for a
    certificate of another key; None for the same key. `certificate_request`:
    a PKCS#10 request, DER or PEM, not together with `public_key`; if its key
    is that of the certificate it is a *Re-certify*, otherwise a *Certify*.
    `certificate` and `public_key` may be an `Id.reference`, a *Reference* of
    KMIP 3.0 (from 1.4.0 on).
    `attributes`: those of the request, without a *Name* and, with an `offset`,
    without an *Activation Date*; if there are none, a
    *Certify* of a `public_key` has the subject of the old certificate.

    Look at `Renewed.problems` before you install the new one: once the server
    made it this does not fail. Before it, it raises `AgilityError`
    (`NOT_KNOWN` if the certificate cannot be read, `SEVERAL` if it is not
    known which one renews it, `REFUSED` if what is asked cannot be done), or
    what the request raised: many servers do not have *Re-certify*. Call it
    again with the same options if it was interrupted or has problems: it goes
    on with the certificate made before. An order to stop, as Ctrl+C, that
    comes once it was made has the `Renewed` in its attribute `renewed`."""
    return now(
        _renew_certificate(
            Now(client), certificate, offset, public_key, certificate_request, attributes
        )
    )


async def renew_certificate_async(
    pool: AsyncPool,
    certificate: str | Id,
    *,
    offset: int | None = None,
    public_key: str | Id | None = None,
    certificate_request: bytes | None = None,
    attributes: list[Item] | None = None,
) -> Renewed:
    """`renew_certificate` over the connections of `pool`, without blocking the
    event loop. The order to stop is here the end of the asyncio task: its
    `CancelledError` has the attribute `renewed`."""
    return await _renew_certificate(
        pool, certificate, offset, public_key, certificate_request, attributes
    )


def renew_certificate_steps(
    version: Version,
    certificate: str | Id,
    *,
    offset: int | None = None,
    public_key: str | Id | None = None,
    certificate_request: bytes | None = None,
    attributes: list[Item] | None = None,
) -> Steps[Renewed]:
    """`renew_certificate` a request at a time, which the program sends with a client of
    KMIP `version`. From 1.6.0 on."""
    return Steps(
        version,
        lambda by: _renew_certificate(
            by, certificate, offset, public_key, certificate_request, attributes
        ),
    )


async def _renew_certificate(  # noqa: PLR0917 - those of the two above
    client: Sender,
    certificate: str | Id,
    offset: int | None,
    public_key: str | Id | None,
    certificate_request: bytes | None,
    attributes: list[Item] | None,
) -> Renewed:
    after = None if offset is None else pointer(c_uint32(whole(offset, "offset")))
    wanted = Item.structure(Tag.ATTRIBUTES, *attributes).encode() if attributes else None
    with keeping() as keep:
        renewal = _ffi.Renewal(
            size=sizeof(_ffi.Renewal),
            certificate=named(certificate, "certificate"),
            offset=after,
            public_key=named(public_key, "public_key"),
            certificate_request=lent(certificate_request, keep),
            attributes=lent(wanted, keep),
        )
        done = await run_steps(
            client,
            lambda _, version: made(lib().kmip_agility_renewal_start, byref(renewal), version),
            ("renewed", lambda done: done.answer and _renewed(done.answer)),
        )
    return _renewed(done.answer)


def _renewed(value: dict[str, Any]) -> Renewed:
    return Renewed(
        _certificate(value["created"]),
        _certificate(value["replaced"]),
        problems_of(value["problems"]),
    )


def _certificate(value: dict[str, Any]) -> InventoryCertificate:
    return InventoryCertificate(
        identifier(value["unique_identifier"], value.get("unique_identifier_kind")),
        value["names"],
        state_of(value["state"]),
        value["subject"],
        value["alternative_names"],
        value["issuer"],
        value["serial_number"],
        _date(value["not_before"]),
        _date(value["not_after"]),
        identifier_in(value, "public_key"),
        identifier_in(value, "replaced_by"),
        value["expiring"],
        value["error"],
        value.get("signature_algorithm"),
        value.get("key_algorithm"),
        value.get("key_length"),
    )


def certificates_json(found: CertificateInventory) -> str:
    """The JSON the library reads, of the certificates there are now."""

    def seconds(date: datetime | None) -> int | None:
        return None if date is None else int((date - EPOCH) // timedelta(seconds=1))

    def one(its: InventoryCertificate) -> dict[str, Any]:
        dates = {"not_before": seconds(its.not_before), "not_after": seconds(its.not_after)}
        # No export says the kind of an identifier.
        names = ("unique_identifier", "public_key", "replaced_by")
        return {**vars(its), **dates, **{name: bare(getattr(its, name)) for name in names}}

    return json.dumps(
        {"complete": found.complete, "certificates": [one(each) for each in found.certificates]}
    )


def _date(seconds: int | None) -> datetime | None:
    if seconds is None:
        return None
    try:
        return EPOCH + timedelta(seconds=seconds)
    except OverflowError:
        # X.509 has a year 0, which Python does not: one such date is not an
        # error of the others.
        return datetime.min.replace(tzinfo=timezone.utc)
