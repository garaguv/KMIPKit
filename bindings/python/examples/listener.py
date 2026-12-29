"""Be the end a KMIP server sends requests to: accept the connections it
opens and answer its *Put*, *Notify*, *Query* and *Discover Versions*.

A server pushes objects (*Put*) and tells that attributes changed
(*Notify*) to clients that listen for it. The program says what to do with
those two; the library answers the rest and writes the responses.

    KMIP_LISTEN=0.0.0.0:5696 KMIP_CERT=client.pem KMIP_KEY=client.key KMIP_CA=kms-ca.pem \\
        python listener.py

    KMIP_LISTEN            Address and port to listen on.          127.0.0.1:5696
    KMIP_CERT, KMIP_KEY    PEM files with the certificate this     required
                           end presents and its key.
    KMIP_CA                PEM file with the authority that        required
                           signed the certificates of the servers
                           to accept.
    KMIP_SERVER_NAME       The name their certificate must be for. any of that
                                                                   authority

It runs until it is stopped. Like quickstart.py, it uses nothing of the
other examples.
"""

from __future__ import annotations

import os
import sys

from kmipkit import (
    Handler,
    KmipError,
    Listener,
    ListenerClosed,
    ListenerOptions,
    TimeoutFailure,
    TlsError,
    tag_name,
    value_name,
)
from kmipkit.constants import Tag
from kmipkit.operations import NotifyRequest, PutRequest


class Print(Handler):
    """What this program does with what a server sends: it prints it. A real
    one would store the object, or drop its copy of what changed. A method
    that returns accepts the request; one that raises `Refusal` refuses it.
    `on_query` is not defined: the library answers *Query* itself."""

    def on_put(self, request: PutRequest) -> None:
        # `request.object` holds the key material. It is a copy that
        # belongs to Python: it can be kept after this method returns.
        put = request.object
        material = put.find(Tag.KEY_MATERIAL) if put is not None else None
        size = len(material.get_bytes() or b"") if material is not None else 0
        function = value_name(Tag.PUT_FUNCTION, request.put_function) or "?"
        kind = (tag_name(put.tag) if put is not None else None) or "?"
        print(f"put: {request.unique_identifier} ({function}, {kind}, {size} bytes of key)")
        sys.stdout.flush()

    def on_notify(self, request: NotifyRequest) -> None:
        changed = len(request.attributes) if request.attributes is not None else 0
        deleted = len(request.deleted_attributes or ())
        print(
            f"notify: {request.unique_identifier} ({changed} attributes changed, {deleted} deleted)"
        )
        sys.stdout.flush()


def required(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        sys.exit(f"error: {name} is not set")
    return value


def main() -> int:
    # Like any TLS server, the listener presents a certificate. It accepts
    # only servers whose own certificate is signed by the authority given and,
    # if that authority signs others too, is for the name of the server: what
    # arrives here is key material to trust.
    address = os.environ.get("KMIP_LISTEN", "127.0.0.1:5696")
    name = os.environ.get("KMIP_SERVER_NAME")
    options = ListenerOptions(
        address=address,
        certificate_file=required("KMIP_CERT"),
        key_file=required("KMIP_KEY"),
        ca_file=required("KMIP_CA"),
        server_names=[name] if name is not None else [],
    )
    try:
        with Listener(options) as listener:
            # The port is the one asked for, or the one the system chose for port 0.
            print(f"listening on {address} (port {listener.port})")
            sys.stdout.flush()
            handler = Print()
            while True:
                try:
                    connection = listener.accept()
                except TimeoutFailure:
                    # Nobody connected in the accept timeout (5 minutes unless
                    # told otherwise): the listener is still usable, accept again.
                    continue
                except TlsError as refused:
                    # A peer that was not accepted: the listener is still usable.
                    print(f"not accepted: {refused.message}", file=sys.stderr)
                    continue
                except ListenerClosed:
                    # Another thread closed it: the end of accepting.
                    return 0
                with connection:
                    print(f"connection from {connection.peer}")
                    sys.stdout.flush()
                    # Answers every request until the server closes the connection.
                    try:
                        end = connection.serve(handler)
                        print(f"the connection ended: {end.name}")
                        sys.stdout.flush()
                    except KmipError as error:
                        print(f"the connection failed: {error.message}", file=sys.stderr)
    except KmipError as error:
        print(f"error: {error.message}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
