"""What the examples share: how to connect to the server the environment
names, as the examples of the core do, a unique name, how to leave nothing
behind, and the central server of the examples that have one. Not an example
itself.

    KMIP_HOST              Host name of the server.            localhost
    KMIP_PORT              Port.                               5696
    KMIP_CA                PEM file with the authority that    the system's
                           signed the server's certificate.
    KMIP_CERT, KMIP_KEY    PEM files with the client           none
                           certificate and its key.
    CENTRAL_CERT,          PEM files with the central          none
    CENTRAL_KEY            server's certificate, for
                           localhost, and its key.
"""

from __future__ import annotations

import os
import shutil
import sys
import time
from datetime import timedelta
from pathlib import Path
from queue import Empty, Queue

from kmipkit import Attributes, Client, Id, KmipError, Options, RequestHook, RevocationReason
from kmipkit.constants import ObjectType, RevocationReasonCode, Tag
from kmipkit.operations import CreateRequest

from kmipkit_agility import CentralServer, CentralStatus, Change, ChangeKind, Connection, Source

#: The sample policy.
SAMPLE = Path(__file__).resolve().parents[3] / "docs" / "agility" / "samples" / "payments.yaml"


def variable(name: str) -> str | None:
    """A variable of the environment, or None if it is not set or is empty."""
    value = os.environ.get(name)
    return value if value else None


def required(name: str) -> str:
    """A variable that must be set; the program ends if it is not."""
    value = variable(name)
    if value is None:
        sys.exit(f"error: {name} is not set")
    return value


def options(request_hook: RequestHook | None = None) -> Options:
    """How to connect to the server the environment names, every request
    going through `request_hook`."""
    settings = Options(
        host=variable("KMIP_HOST") or "localhost",
        ca_file=variable("KMIP_CA"),
        request_hook=request_hook,
    )
    certificate, key = variable("KMIP_CERT"), variable("KMIP_KEY")
    if certificate is not None and key is not None:
        settings.certificate_file = certificate
        settings.key_file = key
    port = variable("KMIP_PORT")
    if port is not None:
        settings.port = int(port)
    return settings


def central_folder(folder: Path) -> Path:
    """`folder`, made the folder of a central server: the sample policy,
    and a clients.yaml that gives it to every program."""
    shutil.copy(SAMPLE, folder)
    (folder / "clients.yaml").write_text(
        'format: 1\nclients:\n  - cn: "*"\n    policies: [payments]\n'
    )
    return folder


def write(folder: Path, text: str, name: str = "payments.yaml") -> None:
    """Puts a new version in the folder as a whole: written apart, then
    renamed over the old one. Bytes, as they may be signed. Windows does not
    replace a file while somebody reads it: it is tried for a second."""
    temporary = folder / f".{name}.new"
    temporary.write_bytes(text.encode())
    for left in reversed(range(100)):
        try:
            temporary.replace(folder / name)
            return
        except PermissionError:
            if not left:
                raise
            time.sleep(0.01)


def central_server(folder: Path) -> CentralServer:
    """A central server of `folder` on a free port, which reads it five
    times a second. It asks the programs for a certificate signed by the
    authority of KMIP_CA."""
    return CentralServer(
        folder,
        required("CENTRAL_CERT"),
        required("CENTRAL_KEY"),
        required("KMIP_CA"),
        address="127.0.0.1:0",
        every=timedelta(milliseconds=200),
    )


def central_source(central: CentralServer) -> Source:
    """What the program reads its policies from: `central`, with the
    certificate of KMIP_CERT."""
    return Source.central(
        Connection(
            "localhost",
            port=central.port,
            ca_file=required("KMIP_CA"),
            certificate_file=required("KMIP_CERT"),
            key_file=required("KMIP_KEY"),
        )
    )


def wait_listening(central: CentralServer) -> None:
    """Waits until the program listens to the server."""
    for _ in range(100):
        if any(client.connected for client in CentralStatus.of(central.status()).clients):
            return
        time.sleep(0.1)
    raise RuntimeError("the program does not listen")


def expect(changes: Queue[Change], kind: ChangeKind) -> Change:
    """Waits for the next change the store tells, which must be of `kind`."""
    try:
        change = changes.get(timeout=10)
    except Empty:
        raise RuntimeError(f"expected {kind.name}, and the store told nothing") from None
    if change.kind != kind:
        raise RuntimeError(f"expected {kind.name}, and the store told {change}")
    return change


def unique_name(what: str) -> str:
    """A name no other run of the example has."""
    return f"kmipkit-example-{what}-{os.getpid()}"


def symmetric_key(algorithm: int, length: int) -> CreateRequest:
    """A symmetric key of `algorithm`, written by the program, not by a recipe."""
    return CreateRequest(
        object_type=ObjectType.SYMMETRIC_KEY,
        attributes=Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, length),
    )


def retire(client: Client, identifier: str | Id | None) -> None:
    """Removes an object from the server whatever state it is in; None is accepted."""
    if identifier is None:
        return
    reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION, None).to_item()
    try:
        client.retire(str(identifier), reason)
    except KmipError as error:
        print(f"could not destroy {identifier}: {error.message}", file=sys.stderr)
