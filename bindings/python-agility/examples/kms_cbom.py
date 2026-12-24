"""What is in the KMS, without any policy: a CycloneDX 1.6 CBOM of its keys and
its certificates on standard output, and on standard error the keys that could
not be read. It changes nothing.

The server is named as for every example (_common.py)."""

from __future__ import annotations

import sys
from datetime import timedelta

from _common import options
from kmipkit import Client

from kmipkit_agility import certificates, inventory


# [cbom]
def cbom(client: Client) -> str:
    keys = inventory(client)
    for key in keys.keys:
        if key.error is not None:
            # !r escapes the server's text.
            print(f"not read: {key.unique_identifier!r}: {key.error!r}", file=sys.stderr)
    # The time is for `expiring`, which a CBOM does not say.
    return keys.cbom(certificates(client, timedelta()))


# [/cbom]


def main() -> int:
    with Client(options()) as client:
        print(cbom(client))
    return 0


if __name__ == "__main__":
    sys.exit(main())
