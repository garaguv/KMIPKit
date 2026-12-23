"""A central server of policies and a program that listens to it: the
server reads the policies from its folder and pushes each new version to
the program, which puts it in force; the keys are still made on the KMS, as
the policy says.

The server's folder is a new one, with the sample policy payments.yaml
and a clients.yaml that gives it to every program; a real server is given
a folder of its own. Besides the variables of every example
(KMIP_HOST, KMIP_CA, KMIP_CERT, KMIP_KEY...), for the KMS: CENTRAL_CERT and
CENTRAL_KEY, the central server's certificate for localhost and its key,
signed by the authority of KMIP_CA, which also signed the program's
certificate (KMIP_CERT).

    python central.py
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

from _common import (
    central_folder,
    options,
    required,
    retire,
    symmetric_key,
    unique_name,
    write,
)
from kmipkit import Client, Refused
from kmipkit.constants import CryptographicAlgorithm

from kmipkit_agility import CentralServer, Connection, Mode, Source, Store


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="kmipkit-example-central") as made:
        return run(central_folder(Path(made)))


def run(folder: Path) -> int:
    # [server]
    # 1. The central server: its certificate, the authority the programs'
    #    certificates are signed by, and its folder. Port 0 is any free port.
    with (
        CentralServer(
            folder,
            required("CENTRAL_CERT"),
            required("CENTRAL_KEY"),
            required("KMIP_CA"),
            address="127.0.0.1:0",
        ) as central,
        # 2. The program: a store of the central server, which reads each
        #    policy from it and listens to what it pushes, on a connection of
        #    its own.
        Store(
            Source.central(
                Connection(
                    "localhost",
                    port=central.port,
                    ca_file=required("KMIP_CA"),
                    certificate_file=required("KMIP_CERT"),
                    key_file=required("KMIP_KEY"),
                )
            )
        ) as store,
        store.guard(Mode.ENFORCE) as guard,
        Client(options(guard.hook)) as client,
    ):
        print(f"the central server listens on {central.address}")
        # [/server]
        key = guard.create_key(client, "payments-dek", unique_name("dek"))
        print(f"made {key.unique_identifier} as the recipe says")
        retire(client, key.unique_identifier)

        # [push]
        # 3. Whoever administers the policies writes a new version, which
        #    also refuses ChaCha20, in the server's folder. The server reads
        #    it within a second and pushes it; here it is asked to now.
        following = (
            (folder / "payments.yaml")
            .read_text()
            .replace("serial: 1", "serial: 2")
            .replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]")
        )
        write(folder, following)
        print(f"the server pushed {len(central.refresh())} new version(s)")
        # The program takes it as it arrives; a refresh makes sure it has.
        store.refresh()
        # [/push]

        try:
            made = client.send(symmetric_key(CryptographicAlgorithm.CHACHA20, 256))
            print("the new version did not refuse ChaCha20", file=sys.stderr)
            retire(client, str(made.unique_identifier))
            return 1
        except Refused as refused:
            print(f"refused, as the new version says: {refused.message}")

        # 4. What the server knows: each program, and the state of each policy
        #    there (status.json in its state folder says the same).
        print("what the server knows:")
        print(json.dumps(central.status(), indent=2))
        return 0


if __name__ == "__main__":
    sys.exit(main())
