"""Find out why something does not work: see the messages, check a request
before sending it, read where an error comes from and what it suggests, and
turn the library's logs on.

    python diagnostics.py
    KMIPKIT_LOG=debug python diagnostics.py        # the logs, without changing it
    KMIP_LOG_TO_PYTHON=1 python diagnostics.py     # the logs, to Python's logging
"""

from __future__ import annotations

import logging
import os
import sys

from _common import name_of, options, report, retire, unique_name

import kmipkit
from kmipkit import (
    Attributes,
    Client,
    Event,
    Id,
    KmipError,
    KmipLibraryError,
    KmipServerError,
    operations,
)
from kmipkit.constants import (
    CryptographicAlgorithm,
    CryptographicUsageMask,
    ObjectType,
    Tag,
)


def trace(event: Event) -> None:
    """1. A trace: every message, as it is exchanged. The text has no
    secrets in it (keys and data are shown as their size, a password as
    "(hidden)"), so it can go to a log. The function is called by the thread that uses the
    client."""
    print(event.text + "\n", file=sys.stderr)


def example(client: Client) -> None:
    # The request form: the request as an object, every field by its name in
    # the specification, the attributes one by one. It is what the methods
    # and their shortcuts (`client.create_aes_key(256, KeyPurpose.ENCRYPT, name=...)` builds this
    # same request) build and send; a program writes it itself to keep a
    # request, check or preview it before sending it, put it in a batch
    # later, or give a field no shortcut has (docs/python/requests.md).
    attributes = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_name(unique_name("diagnostics"))
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.ENCRYPT)
    )
    create = operations.CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)

    # 2. A request can be seen and checked before it is sent. The preview is
    #    the message as it would travel; validating says whether it can be
    #    written in the KMIP version of the connection.
    print(f"--- what would be sent ---\n{client.preview_request(create)}")
    client.validate_request(create)
    key = client.send(create).unique_identifier
    try:
        # Something this version of KMIP does not have is found without the
        # server: before KMIP 3.0 an object cannot be fetched by its name.
        by_name = operations.GetRequest(unique_identifier=Id.name("backups"))
        try:
            client.validate_request(by_name)
        except KmipError as refusal:
            print(f"--- not valid in KMIP {client.version} ---\n{refusal.message}\n")

        # 3. An error says where it comes from and what happened; its hint,
        #    when there is one, what to try; its detail, what is technical.
        #    The trace has printed the message and the hint already. The
        #    first question: did the server answer, or was there nothing to
        #    act on?
        try:
            client.get("there is no such object")
        except KmipServerError as refusal:
            print(f"--- an error ---\n{refusal.message}")
            if refusal.hint is not None:
                print(f"hint: {refusal.hint}")
            # Errors are data, too: a program can tell them apart.
            reason = name_of(Tag.RESULT_REASON, refusal.result_reason)
            print(f"the server refused; kind: {refusal.kind.name}, result reason: {reason}")
        except KmipLibraryError as failure:
            print(f"--- an error ---\n{failure.message}")
            if failure.detail is not None:
                print(f"detail: {failure.detail}")
            print(f"the library's error; kind: {failure.kind.name}")

        # 4. A response keeps the message it was read from, exactly as it
        #    arrived, for when even the trace is not enough.
        got = client.get(key)
        print(f"\n--- the raw response: {len(got.raw_ttlv or b'')} bytes of TTLV ---")
    finally:
        retire(client, key)


def main() -> int:
    # 5. The library's logs: off unless asked for. KMIPKIT_LOG turns them on
    #    without changing the program; here the program does, and gives them
    #    to Python's logging. What a program sets wins over the environment.
    if os.environ.get("KMIP_LOG_TO_PYTHON"):
        logging.basicConfig()
        kmipkit.enable_logging(logging.INFO)
    settings = options()
    settings.trace = trace
    try:
        with Client(settings) as client:
            example(client)
    except KmipError as error:
        return report(error)
    return 0


if __name__ == "__main__":
    sys.exit(main())
