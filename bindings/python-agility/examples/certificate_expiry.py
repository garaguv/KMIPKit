"""The certificates of the server that end within 30 days and, if one is
named, its renewal for the same key pair. Without an argument it changes
nothing. No policy is needed.

The server is named as for every example (_common.py)."""

from __future__ import annotations

import sys
from datetime import timedelta

from _common import options
from kmipkit import Client, Id

from kmipkit_agility import certificates, renew_certificate


# [expiring]
def expiring(client: Client) -> None:
    found = certificates(client, timedelta(days=30))
    if not found.complete:
        print("the server did not give every certificate it says it has")
    for one in found.certificates:
        # !r escapes the server's text.
        if one.expiring is None:
            # Not a no: somebody has to look at it.
            print(f"not known: {one.unique_identifier!r}: {one.error!r}")
        elif one.expiring:
            print(f"expires: {one.unique_identifier!r}, {one.subject!r}, at {one.not_after}")


# [/expiring]


# [renew]
def renew(client: Client, identifier: str | Id) -> None:
    # Of a new key: with its public_key, or a certificate_request.
    renewed = renew_certificate(client, identifier)
    print(f"renewed: {renewed.created.unique_identifier!r} replaces {identifier!r}")
    for problem in renewed.problems:
        print(f"look at it before you install it: {problem.kind.value}: {problem.message!r}")
    # The old one is still in the server, and Active: revoke it once the new
    # one is installed everywhere.


# [/renew]


def main() -> int:
    with Client(options()) as client:
        if len(sys.argv) > 1:
            renew(client, sys.argv[1])
        else:
            expiring(client)
    return 0


if __name__ == "__main__":
    sys.exit(main())
