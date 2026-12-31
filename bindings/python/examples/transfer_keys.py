"""Move a key of one KMIP server to another, wrapped on the way: first a
rehearsal, which writes nothing, and then the transfer, with its report and the
table of old and new identifiers. From 1.3.0 on.

The source is the server of every example. The target is named by
KMIP_TARGET_HOST, KMIP_TARGET_PORT, KMIP_TARGET_CA, KMIP_TARGET_CERT and
KMIP_TARGET_KEY; what is not set is as in the source. KMIP_WRAPPING_KEY and
KMIP_TARGET_WRAPPING_KEY are the same AES key, by its identifier in each server:
docs/transfer.md says how to put it in both.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from _common import create_aes_key, options, retire, run, unique_name, variable

from kmipkit import Client, transfer
from kmipkit.constants import CryptographicUsageMask


def new_server() -> Client:
    settings = options()
    settings.host = variable("KMIP_TARGET_HOST") or settings.host
    port = variable("KMIP_TARGET_PORT")
    settings.port = int(port) if port else settings.port
    settings.ca_file = variable("KMIP_TARGET_CA") or settings.ca_file
    if variable("KMIP_TARGET_CERT") is not None:
        settings.certificate_file = variable("KMIP_TARGET_CERT")
        settings.key_file = variable("KMIP_TARGET_KEY")
    settings.profile = None  # The one of the environment is of the source.
    return Client(settings)


def example(source: Client) -> None:
    in_source, in_target = variable("KMIP_WRAPPING_KEY"), variable("KMIP_TARGET_WRAPPING_KEY")
    if in_source is None or in_target is None:
        sys.exit(
            "KMIP_WRAPPING_KEY and KMIP_TARGET_WRAPPING_KEY are not set: the key both servers have"
        )
    # A key to move; yours are there already.
    usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
    key = create_aes_key(source, unique_name("transfer"), usage)
    try:
        with new_server() as target, tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "old-kms.journal"  # Yours: a place that stays.
            wrapping_key = (in_source, in_target)
            # `everything=True` in place of `only` moves all the client can see.
            rehearsal = transfer.run(
                source,
                target,
                "old-kms",
                journal,
                wrapping_key=wrapping_key,
                only=[str(key)],
                dry_run=True,
            )
            print(rehearsal.text)

            report = transfer.run(
                source, target, "old-kms", journal, wrapping_key=wrapping_key, only=[str(key)]
            )
            print(report.text)  # report.json has all of it, for a program.
            print(report.csv)

            for moved in report.objects:
                # Only what this run made: with no way, it was there already.
                if moved.way is not None:
                    retire(target, moved.target_id)
    finally:
        retire(source, key)


if __name__ == "__main__":
    sys.exit(run(example))
