"""Talk to two servers that need different things, with the same code.

Each server gets its own `Options`; one of them a server profile, the
settings the library keeps for a product at a version (masks written as
numbers, enumeration values in hexadecimal... for Cosmian KMS 5.30.0). The
code that uses them never asks which server it talks to. One request then
says something of its own, before what its connection says. Each server is
also asked which product it is, and which profile there is for it: only a
suggestion, which the program prints.

    KMIP_PROFILE_PORT=9998 KMIP_PROFILE_HTTPS=1 KMIP_PROFILE="Cosmian KMS 5.30.0" \\
        python profiles.py

The first server is the one KMIP_HOST, KMIP_PORT... name, taken as one
that follows KMIP. The second is on the same host, at KMIP_PROFILE_PORT
(the same port if not set; with KMIP_PROFILE_HTTPS set, in HTTPS and JSON),
with the profile KMIP_PROFILE names: the product and its version
(Cosmian KMS 5.30.0 if not set). KMIP_PROFILE_FILE is a profile to load
first (docs/profiles/format.md), which KMIP_PROFILE can then name.
"""

from __future__ import annotations

import dataclasses
import sys

from _common import create_aes_key, options, report, retire, unique_name, variable

from kmipkit import Call, Client, KmipError, Options, Profile
from kmipkit.constants import CryptographicUsageMask, Encoding, KeyFormatType, UnreadableAttributes


def servers() -> dict[str, Options]:
    """Each server, by what the program calls it, with its options."""
    # A profile the library does not have, from a file: loaded first, so
    # that KMIP_PROFILE can name it.
    file = variable("KMIP_PROFILE_FILE")
    if file is not None:
        Profile.load(file)
    # KMIP_PROFILE is the second server's here: the first has none.
    standard = dataclasses.replace(options(), profile=None)
    named = variable("KMIP_PROFILE") or "Cosmian KMS 5.30.0"
    product, version = named.rsplit(" ", 1) if " " in named else (named, "")
    # A profile the library does not have, or a version it was not prepared
    # for, is an error here, before anything is sent: its message names the
    # versions the library knows.
    profiled = dataclasses.replace(standard, profile=Profile.find(product, version))
    port = variable("KMIP_PROFILE_PORT")
    if port is not None:
        profiled.port = int(port)
    if variable("KMIP_PROFILE_HTTPS") is not None:
        profiled.https = True
        profiled.encoding = Encoding.JSON
    return {"the standard": standard, str(profiled.profile): profiled}


def use(client: Client) -> None:
    """The same work, whatever the server: create a key, read it back,
    destroy it."""
    usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
    key = create_aes_key(client, unique_name("profiles"), usage)
    try:
        # One request may say more than its connection: this one keeps
        # apart the attributes of the answer it cannot read, instead of
        # failing (UnreadableAttributes.KEEP), whatever the server's profile
        # says.
        got = client.get(
            key,
            key_format_type=KeyFormatType.RAW,
            call=Call(unreadable_attributes=UnreadableAttributes.KEEP),
        )
        length = len(got.object.key_bytes(client.version)) if got.object is not None else 0
        print(f"  created a key of {8 * length} bits and read it back")
    finally:
        retire(client, key)


def main() -> int:
    try:
        for name, settings in servers().items():
            print(f"{name}:")
            with Client(settings) as client:
                # What the server says it is, and its profile: the program
                # decides whether to use it.
                detected = client.detect_profile()
                print(f"  {detected}")
                use(client)
    except KmipError as error:
        return report(error)
    return 0


if __name__ == "__main__":
    sys.exit(main())
