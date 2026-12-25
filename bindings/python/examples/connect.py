"""Connect to a KMIP server with mutual TLS and ask it what it can do.

This is the first thing to run against a new server: if it works, the
certificates are right, and it prints which KMIP versions and operations
the server offers.

    KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \\
        python connect.py
"""

from __future__ import annotations

import os
import sys
from collections.abc import Sequence

from _common import name_of, report, trace

from kmipkit import Client, KmipError, Options, Profile
from kmipkit.constants import QueryFunction, Tag


def print_values(what: str, tag: int, values: Sequence[int] | None) -> None:
    """Writes the names of the values of a list, separated by commas."""
    print(f"{what}: " + ", ".join(name_of(tag, value) for value in values or ()))


def example() -> None:
    host = os.environ.get("KMIP_HOST", "localhost")

    # What is left at 0 or None is the default of the library.
    options = Options(host=host)

    # Mutual TLS: the client checks the server's certificate against an
    # authority, and proves who it is with a certificate of its own. Most
    # KMIP servers identify the user by that certificate.
    options.ca_file = os.environ.get("KMIP_CA")  # if None, the authorities of the system
    if "KMIP_CERT" in os.environ and "KMIP_KEY" in os.environ:
        options.certificate_file = os.environ["KMIP_CERT"]
        options.key_file = os.environ["KMIP_KEY"]

    # TTLV over TLS on port 5696 is what every KMIP server offers. Others:
    #   options.port = 9998; options.https = True   messages in HTTPS requests
    #   options.encoding = Encoding.JSON            JSON instead of TTLV
    #   options.versions = [Version.V2_1]           do not ask, speak this version
    #   options.username, options.password          a user name and password too
    #   options.groups = "X25519MLKEM768:x25519"    a post-quantum key exchange first
    if "KMIP_PORT" in os.environ:
        options.port = int(os.environ["KMIP_PORT"])
    # What the server needs beyond KMIP, and every message as text.
    if os.environ.get("KMIP_PROFILE"):
        named = os.environ["KMIP_PROFILE"]
        product, release = named.rsplit(" ", 1) if " " in named else (named, "")
        options.profile = Profile.find(product, release)
    if os.environ.get("KMIP_TRACE"):
        options.trace = trace

    # Connecting agrees on the KMIP version the server prefers of those both
    # ends speak. The connection is closed when the `with` block ends.
    with Client(options) as client:
        # A `Version`: printed as people write it, "2.1".
        print(f"connected to {host}, speaking KMIP {client.version}")
        # What TLS agreed on: the group is a post-quantum one (X25519MLKEM768)
        # when both ends have OpenSSL 3.5 or something like it.
        tls = client.tls_details
        if tls is not None:
            print(f"TLS: {tls.version}, {tls.cipher_suite}, group {tls.group or 'none'}")

        versions = client.discover_versions()
        spoken = []
        for item in versions.protocol_versions or ():
            # A Protocol Version, read as a `Version` (one the library does
            # not speak, 1.4, is one too).
            version = item.get_protocol_version()
            if version is not None:
                spoken.append(str(version))
        print("the server speaks KMIP " + ", ".join(spoken))

        answer = client.query(
            query_functions=[
                QueryFunction.QUERY_SERVER_INFORMATION,
                QueryFunction.QUERY_OPERATIONS,
                QueryFunction.QUERY_OBJECTS,
            ]
        )
        if answer.vendor_identification is not None:
            print(f"vendor: {answer.vendor_identification}")
        print_values("operations", Tag.OPERATION, answer.operations)
        print_values("object types", Tag.OBJECT_TYPE, answer.object_types)


def main() -> int:
    try:
        example()
    except KmipError as error:
        return report(error)
    return 0


if __name__ == "__main__":
    sys.exit(main())
