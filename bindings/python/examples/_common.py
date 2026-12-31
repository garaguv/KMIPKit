"""What every example shares: where the server is, and what to do when a
call fails. Not an example itself.

The server is named with environment variables, so that the examples run
against any KMIP server without editing them:

    KMIP_HOST              Host name of the server.            localhost
    KMIP_PORT              Port.                               5696
    KMIP_CA                PEM file with the authority that    the system's
                           signed the server's certificate.
    KMIP_CERT, KMIP_KEY    PEM files with the client           none
                           certificate and its key.
    KMIP_PROFILE           The product and version of the      none
                           server, if the library has a
                           profile for it: "Cosmian KMS
                           5.30.0".
    KMIP_CONNECTION        "per-request" opens a connection    one that
                           for each request, for a server      stays open
                           that closes it after each answer.
    KMIP_TRACE             Set to anything to print every      off
                           message exchanged.
"""

from __future__ import annotations

import contextlib
import os
import sys
from collections.abc import Callable

from kmipkit import (
    Client,
    Event,
    Id,
    Item,
    KmipError,
    Options,
    Profile,
    RevocationReason,
    value_name,
)
from kmipkit.constants import Connection, KeyPurpose, RevocationReasonCode, Tag


def variable(name: str) -> str | None:
    """A variable of the environment, or None if it is not set or is empty."""
    value = os.environ.get(name)
    return value if value else None


def trace(event: Event) -> None:
    """The trace function of KMIP_TRACE: every event, as text, to stderr."""
    print(event.text, file=sys.stderr)


def options() -> Options:
    """How to connect to the server the environment names. connect.py does
    the same step by step."""
    settings = Options(host=variable("KMIP_HOST") or "localhost", ca_file=variable("KMIP_CA"))
    certificate, key = variable("KMIP_CERT"), variable("KMIP_KEY")
    if certificate is not None and key is not None:
        settings.certificate_file = certificate
        settings.key_file = key
    port = variable("KMIP_PORT")
    if port is not None:
        if not port.isdigit() or not 0 < int(port) < 65536:
            sys.exit(f"KMIP_PORT is not a port number: {port}")
        settings.port = int(port)
    profile = variable("KMIP_PROFILE")
    if profile is not None:
        # A server that reads only some of the forms KMIP allows gets them
        # from its profile.
        product, release = profile.rsplit(" ", 1) if " " in profile else (profile, "")
        settings.profile = Profile.find(product, release)
    connection = variable("KMIP_CONNECTION")
    if connection == "per-request":
        settings.connection = Connection.PER_REQUEST
    elif connection not in (None, "persistent"):
        sys.exit(f"KMIP_CONNECTION is persistent or per-request, not {connection}")
    if variable("KMIP_TRACE") is not None:
        settings.trace = trace
    return settings


def name_of(tag: int, value: int) -> str:
    """The name the specification gives to a value of the enumeration that
    the tag holds ("Create" for Tag.OPERATION and Operation.CREATE), or "?"
    for a value the standard does not define (a vendor's own)."""
    return value_name(tag, value) or "?"


def report(error: KmipError) -> int:
    """Says why a call failed: the kind of error, what happened, what the
    server gave as its reason if it was the server that refused, and, when
    the library knows, what may fix it. `str(error)` says all of it in one
    go; here it is spelled out. Gives the exit code."""
    print(f"error ({error.kind.name}): {error.message}", file=sys.stderr)
    if error.result_reason:
        print(f"result reason: {name_of(Tag.RESULT_REASON, error.result_reason)}", file=sys.stderr)
    if error.hint is not None:
        print(f"hint: {error.hint}", file=sys.stderr)
    return 1


def run(example: Callable[[Client], None]) -> int:
    """Connects and runs an example, reporting its error if it fails."""
    try:
        with Client(options()) as client:
            example(client)
    except KmipError as error:
        return report(error)
    return 0


def unique_name(what: str) -> str:
    """A name no other run of the examples uses."""
    return f"kmipkit-example-{what}-{os.getpid()}"


def revocation_reason(message: str | None = None) -> Item:
    """Why an object is revoked: the *Revocation Reason* structure, as the
    item Revoke takes. The examples always give the same code."""
    return RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION, message).to_item()


def create_aes_key(client: Client, name: str, usage: int) -> str | Id:
    """Creates an AES key of 256 bits called `name` that may do what `usage`
    says (`CryptographicUsageMask`), and gives its identifier: the shortcut
    `client.create_aes_key`, as key_lifecycle.py explains."""
    created = client.create_aes_key(256, KeyPurpose.ENCRYPT, name=name, usage=usage)
    return created.unique_identifier


def retire(client: Client, identifier: str | Id | None) -> None:
    """Removes an object from the server whatever state it is in, so that an
    example leaves nothing behind: `client.retire` revokes it if it is
    Active, then destroys it. key_lifecycle.py shows it too. If the
    server refuses that, it is asked again without a reason, which KMIP 3.0
    lets a *Deactivate* leave out. None is accepted: an object that was never
    created."""
    if identifier is None:
        return
    try:
        client.retire(identifier, revocation_reason())
    except KmipError as error:
        with contextlib.suppress(KmipError):
            client.deactivate(unique_identifier=identifier)
        try:
            client.destroy(identifier)
        except KmipError:
            print(f"could not destroy {identifier}: {error.message}", file=sys.stderr)
