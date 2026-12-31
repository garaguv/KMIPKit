"""Writes, in a folder with its version, what a 1.x of kmipkit-agility leaves on
disk: the serials of a store, and the journal and the history of a central
server. They are kept as they are, for every later version reads them: this says
how they were made, and is not run again.

    pip install kmipkit==1.6.1 kmipkit-agility==1.6.1   # and 1.5.1
    python crates/kmipkit-agility/tests/fixtures/older/made.py

It needs the program `openssl`. Of the policy `orders`, both have the serial 2;
`before.yaml` is the serial 1, and `after.yaml` the serial 3.
"""

import importlib.metadata
import subprocess
import tempfile
import time
from pathlib import Path

from kmipkit_agility import CentralServer, Mode, SigningKey, Source, Store, TrustedKey


def openssl(*words: str | Path) -> None:
    subprocess.run(["openssl", *words], check=True, capture_output=True)


here = Path(__file__).parent / importlib.metadata.version("kmipkit-agility")
here.mkdir()
with tempfile.TemporaryDirectory() as name:
    folder = Path(name)
    openssl("genpkey", "-algorithm", "ED25519", "-out", folder / "private.pem")
    openssl(
        "pkey", "-in", folder / "private.pem", "-pubout", "-out", here / "public.pem"
    )
    signing = SigningKey((folder / "private.pem").read_bytes())
    trusted = TrustedKey((here / "public.pem").read_bytes())

    def signed(serial: int) -> str:
        return signing.sign_with(f"format: 1\nname: orders\nserial: {serial}\n", None)

    (here / "before.yaml").write_text(signed(1))
    (here / "after.yaml").write_text(signed(3))
    policies = folder / "policies"
    policies.mkdir()
    (policies / "orders.yaml").write_text(signed(2))
    serials = here / "serials.json"
    store = Store(
        Source.folder(policies), signed_by=[trusted], remember_serials=serials
    )
    store.guard(Mode.ENFORCE)
    (policies / "clients.yaml").write_text(
        'format: 1\nclients:\n  - cn: "*"\n    policies: [orders]\n'
    )
    key, certificate = folder / "server.key", folder / "server.pem"
    words = "req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=localhost"
    openssl(*words.split(), "-keyout", key, "-out", certificate)
    server = CentralServer(
        policies,
        certificate,
        key,
        certificate,
        address="127.0.0.1:0",
        signed_by=[trusted],
        state=here / "state",
    )
    while not (here / "state" / "journal.jsonl").exists():
        time.sleep(0.1)
    server.close()
