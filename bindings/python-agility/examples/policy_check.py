"""Whether a KMS can make the keys of a policy, before the policy is
published: asked by the program of its own KMS, and by a central server of
the KMSs each program registered. The KMS is sent a *Query* and nothing
else, and no program applies the policy.

The variables are those of the example central.py.

    python policy_check.py
"""

from __future__ import annotations

import sys
import tempfile
import time
from datetime import timedelta
from pathlib import Path

from _common import central_folder, options, required
from kmipkit import Client

from kmipkit_agility import (
    CentralServer,
    CheckState,
    Connection,
    KmsReport,
    Mode,
    Policy,
    Source,
    Store,
)

# The policy its author thinks of publishing.
NEXT = """\
format: 1
name: next
recipes:
  next-dek:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
  next-legacy:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: Twofish, Cryptographic Length: 256}
  next-signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ML-DSA-65}
"""


def connection(host: str, port: int) -> Connection:
    """A connection to `host`, with the certificates of the environment."""
    return Connection(
        host,
        port=port,
        ca_file=required("KMIP_CA"),
        certificate_file=required("KMIP_CERT"),
        key_file=required("KMIP_KEY"),
    )


# Names and reasons come from the programs and their KMSs, and may hold
# anything: !r escapes what would reach the terminal.
def show(indent: str, report: KmsReport) -> None:
    for recipe in report.recipes:
        print(f"{indent}{recipe.recipe!r}: {recipe.can.value}, {recipe.why!r}")


def ask(central: CentralServer, store: Store, kms: Connection) -> int:
    # [ask]
    # The program says which of its KMSs may be checked: here two names
    # for one KMS.
    for name in ("main", "backup"):
        store.check_with(name, kms)
    with store.guard(Mode.ENFORCE):
        # The server asks every program, for 30 seconds at most. Just
        # started, the program may not listen yet: asked again, for 10
        # seconds.
        for _ in range(100):
            answers = central.check(NEXT, "*", timedelta(seconds=30))
            if answers and answers[0].outcome.state is not CheckState.NOT_CONNECTED:
                break
            time.sleep(0.1)
        else:
            print("error: the program does not listen to the server", file=sys.stderr)
            return 1
    for answer in answers:
        print(f"{answer.cn!r}: {answer.outcome.state.value}")
        for checked in answer.outcome.connections:
            if checked.report is None:
                print(f"  {checked.name!r}: not checked: {checked.error!r}")
            else:
                print(f"  {checked.name!r}: KMIP {checked.report.version}")
                show("    ", checked.report)
    # [/ask]
    return 0


def main() -> int:
    core = options()
    # [alone]
    with Client(core) as client, Policy.from_yaml(NEXT) as policy:
        show("", policy.check(client))
    # [/alone]

    kms = connection(core.host, core.port or 5696)
    with (
        tempfile.TemporaryDirectory(prefix="kmipkit-example-check") as made,
        CentralServer(
            central_folder(Path(made)),
            required("CENTRAL_CERT"),
            required("CENTRAL_KEY"),
            required("KMIP_CA"),
            address="127.0.0.1:0",
        ) as central,
        Store(Source.central(connection("localhost", central.port))) as store,
    ):
        return ask(central, store, kms)


if __name__ == "__main__":
    sys.exit(main())
