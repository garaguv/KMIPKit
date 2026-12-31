"""Prints the lines `data` of the common cases `made_by_an_older_version`,
`transfer_journal_of_an_older_version` and `agility_policy_signed_by_an_older_version`:
what KMIPKit 1.6.1 wrote, which every later version reads. They are kept as they are: this says how they were made, and is
not run again.

    pip install kmipkit==1.6.1 kmipkit-agility==1.6.1
    python tests/common/made-by-1.6.1.py target/debug/kmipkit-test-server

It needs the program `openssl`, which makes the keys that sign.
"""

import dataclasses
import importlib.metadata
import subprocess
import sys
import tempfile
from pathlib import Path

from kmipkit import BlindIndex, Client, Envelope, Options, transfer
from kmipkit_agility import Policy, SigningKey, TrustedKey

POLICY = """format: 1
name: payments
serial: 7
rules:
  - rule: no-des
    field: Cryptographic Algorithm
    deny: [DES]
"""


def of_the_core(client: Client) -> None:
    context, text = (
        b"table=users;column=iban",
        b"KMIPKit envelope, segment after segment.",
    )
    for suite in (1, 2):
        with Envelope("vector-kms-key") as envelope:
            envelope.suite(suite).segment_size(16)
            for plaintext, of in ((text, context), (b"", b"")):
                sealed = envelope.seal(client, plaintext, of)
                assert Envelope.info(sealed).segment_size == 16 and sealed[5] == suite
                print(
                    f"data value {of.hex() or '-'} {plaintext.hex() or '-'} {sealed.hex()}"
                )
    column, value = b"customers.iban", b"ES9121000418450200051332"
    with Envelope("vector-kms-key") as envelope:
        plain = BlindIndex.new_key(envelope, client)
        for kind, key in (
            ("any", plain),
            ("column", BlindIndex.new_key(envelope, client, column)),
            ("column", BlindIndex.bind_key(envelope, client, plain, column)),
        ):
            with BlindIndex(envelope, client, key, column) as index:
                fingerprint = index.fingerprint(value)
            print(f"data {kind} {column.hex()} {value.hex()} {key.hex()} {fingerprint}")


def of_crypto_agility(directory: Path) -> None:
    for kind, digest in (
        ("ED25519", None),
        ("EC -pkeyopt ec_paramgen_curve:P-256", "sha256"),
        ("RSA -pkeyopt rsa_keygen_bits:2048", "sha384"),
    ):
        private, public = directory / "private.pem", directory / "public.pem"
        words = [
            "openssl",
            "genpkey",
            "-algorithm",
            *kind.split(),
            "-out",
            str(private),
        ]
        subprocess.run(words, check=True, capture_output=True)
        words = ["openssl", "pkey", "-in", str(private), "-pubout", "-out", str(public)]
        subprocess.run(words, check=True)
        signed = SigningKey(private.read_bytes()).sign_with(POLICY, digest)
        trusted = TrustedKey(public.read_bytes())
        assert Policy.from_signed_yaml(signed, [trusted]).name == "payments"
        print(f"data {public.read_bytes().hex()} {signed.encode().hex()}")


for package in ("kmipkit", "kmipkit-agility"):
    assert importlib.metadata.version(package) == "1.6.1", package
with tempfile.TemporaryDirectory() as name:
    folder = Path(name)
    pipe = subprocess.PIPE
    with subprocess.Popen(
        [sys.argv[1], name], stdin=pipe, stdout=pipe, text=True
    ) as server:
        assert server.stdin is not None and server.stdout is not None
        server.stdout.readline()
        server.stdin.write("envelope\n")
        server.stdin.flush()
        port = int(server.stdout.readline().split()[1])
        options = Options(
            host="localhost",
            port=port,
            ca_file=folder / "ca.pem",
            certificate_file=folder / "client.pem",
            key_file=folder / "client.key",
        )
        with Client(options) as client:
            of_the_core(client)
        server.stdin.write("transfer import\n")
        server.stdin.flush()
        ports = server.stdout.readline().split()[1:]
        with (
            Client(dataclasses.replace(options, port=int(ports[0]))) as source,
            Client(dataclasses.replace(options, port=int(ports[1]))) as target,
        ):
            transfer.run(
                source, target, "old", folder / "journal", allow_clear_material=True
            )
        # Of `transfer_journal_of_an_older_version`, which has the first seven lines.
        lines = (folder / "journal").read_bytes().splitlines(keepends=True)
        print("data", b"".join(lines[:7]).hex())
        server.stdin.close()
    of_crypto_agility(folder)
