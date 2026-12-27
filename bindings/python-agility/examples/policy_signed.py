"""Accept only policies signed by whoever administers them: a store given a
public key refuses a version that is not signed with its private key, or
that was changed after it was signed, and keeps the previous one. The
policy is docs/agility/samples/payments.yaml, copied to a folder of the
example's own.

The two keys are PEM files, of any algorithm OpenSSL signs with:

    openssl genpkey -algorithm ed25519 -out signing.pem
    openssl pkey -in signing.pem -pubout -out trusted.pem
    python policy_signed.py signing.pem trusted.pem

A real program has only the public key; whoever signs the policies has the
private one, and signs them elsewhere.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from _common import SAMPLE, options, retire, symmetric_key, unique_name, write
from kmipkit import Client, Refused
from kmipkit.constants import CryptographicAlgorithm

from kmipkit_agility import ChangeKind, Mode, SigningKey, Source, Store, TrustedKey


def run(folder: Path, signing: SigningKey, trusted: TrustedKey) -> int:
    first = SAMPLE.read_bytes().decode()
    # [signed]
    # 1. The policy, signed: its last line is the signature.
    write(folder, signing.sign(first))

    # 2. A store that takes only what the trusted key signed.
    with (
        Store(Source.folder(folder), signed_by=[trusted]) as store,
        store.guard(Mode.ENFORCE) as guard,
        Client(options(guard.hook)) as client,
    ):
        key = guard.create_key(client, "payments-dek", unique_name("dek"))
        print(f"made {key.unique_identifier} as the signed recipe says")
        retire(client, key.unique_identifier)

        # 3. Someone changes the file without the private key, to let
        #    128-bit AES keys in: refused, and the signed version stays.
        signed = (folder / "payments.yaml").read_bytes().decode()
        write(folder, signed.replace("at_least: 256", "at_least: 128"))
        changes = store.refresh()
        if [change.kind for change in changes] != [ChangeKind.INVALID]:
            print("an unsigned change was put in force", file=sys.stderr)
            return 1
        print(f"the store says: {changes[0].message}")
        try:
            made = client.send(symmetric_key(CryptographicAlgorithm.AES, 128))
            print("an unsigned change was put in force", file=sys.stderr)
            retire(client, str(made.unique_identifier))
            return 1
        except Refused:
            print("AES-128 is still refused")

        # 4. A new version, with a higher serial, signed with the private
        #    key: put in force. A signed version is replaced only by a
        #    later one.
        following = first.replace("serial: 1", "serial: 2").replace(
            "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]"
        )
        write(folder, signing.sign(following))
        for change in store.refresh():
            print(f"the store says of the new signed version: {ChangeKind(change.kind).name}")

        # 5. The first version again, as whoever took the folder over
        #    would put it back: its signature is good, its serial is not
        #    higher. Refused.
        write(folder, signing.sign(first))
        for change in store.refresh():
            print(f"the store says of the older signed version: {change.message}")
        return 0
    # [/signed]


def main() -> int:
    if len(sys.argv) != 3:
        sys.exit("usage: policy_signed.py <signing.pem> <trusted.pem>")
    with (
        # Whoever runs the example names two files of their own.
        SigningKey(Path(sys.argv[1]).read_bytes()) as signing,  # NOSONAR
        TrustedKey(Path(sys.argv[2]).read_bytes()) as trusted,  # NOSONAR
        tempfile.TemporaryDirectory(prefix="kmipkit-example-signed") as folder,
    ):
        return run(Path(folder), signing, trusted)


if __name__ == "__main__":
    sys.exit(main())
