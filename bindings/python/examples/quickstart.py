"""The first request: connect, have the server make a key, read it back and
destroy it.

This file is a whole program and uses nothing of the other examples, so
that it can be copied as the first file of a new project.

    KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \\
        python quickstart.py

With a server the library has a profile for, say which it is, its product
and version: KMIP_PROFILE="Cosmian KMS 5.30.0".
"""

from __future__ import annotations

import os
import sys

from kmipkit import Client, KmipError, Options, Profile
from kmipkit.constants import CryptographicUsageMask


def run() -> None:
    # Where the server is, from the environment.
    options = Options(host=os.environ.get("KMIP_HOST", "localhost"))
    options.port = int(os.environ.get("KMIP_PORT", "5696"))

    # Whom to trust (the authority that signed the server's certificate)
    # and who we are (a client certificate and its private key).
    options.ca_file = os.environ.get("KMIP_CA")
    if "KMIP_CERT" in os.environ and "KMIP_KEY" in os.environ:
        options.certificate_file = os.environ["KMIP_CERT"]
        options.key_file = os.environ["KMIP_KEY"]

    # Which server it is, if it is a product the library has a profile for
    # ("Cosmian KMS 5.30.0"): the profile sets what that server needs where
    # it reads only some of the forms KMIP allows. A server that follows
    # KMIP needs none.
    if "KMIP_PROFILE" in os.environ:
        named = os.environ["KMIP_PROFILE"]
        product, release = named.rsplit(" ", 1) if " " in named else (named, "")
        options.profile = Profile.find(product, release)

    # Connecting agrees on the KMIP version the server prefers of those both
    # ends speak. The connection is closed when the `with` block ends.
    with Client(options) as client:
        # A `Version`: printed as people write it, "2.1".
        version = client.version
        print(f"connected, speaking KMIP {version}")

        # The server makes a 256-bit AES key that may encrypt and decrypt,
        # and answers with its identifier. Rust's
        # `client.create_aes_key(256).usage(...)`.
        created = client.create_aes_key(
            256, usage=CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
        )
        key = created.unique_identifier
        print(f"created {key}")

        try:
            # Get returns the object. The library's copy of the key is erased
            # when the call returns; `key_bytes` is a copy in Python's memory.
            got = client.get(key)
            material = got.object.key_bytes(version)
            print(f"read it back: {len(material)} bytes of key")
        finally:
            # Also if the Get failed.
            client.destroy(key)
            print(f"destroyed {key}")


def main() -> int:
    try:
        run()
    except KmipError as error:
        # An error says what happened; its hint, what may fix it.
        print(f"error: {error.message}", file=sys.stderr)
        if error.hint is not None:
            print(f"hint: {error.hint}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
