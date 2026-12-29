"""Policies kept in a folder, changed while the program runs: a store reads
them and puts each new version in force in its guard. A stricter version
refuses ChaCha20 from then on; a version with a mistake is reported, and
the previous one stays. The policy is docs/agility/samples/payments.yaml,
copied to a folder of the example's own.

    python store.py
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from _common import SAMPLE, options, retire, symmetric_key, unique_name, write
from kmipkit import Client, Refused
from kmipkit.constants import CryptographicAlgorithm

from kmipkit_agility import Change, ChangeKind, Guard, Mode, Source, Store


# [told]
def told(change: Change) -> None:
    """What the store tells: on the thread that read the policy."""
    if change.kind == ChangeKind.APPLIED:
        print(f"the store put a new version of {change.policy} in force")
    else:
        print(f"the store says of {change.policy}: {change.message}")


# [/told]


def make(client: Client, guard: Guard) -> None:
    key = guard.create_key(client, "payments-dek", unique_name("dek"))
    print(f"made {key.unique_identifier} as the recipe payments-dek says")
    retire(client, key.unique_identifier)


def run(folder: Path, first: str) -> int:
    # [store]
    # 1. A store of the folder, and a guard that applies every policy in it.
    #    Without every=..., no thread of its own: the program calls refresh.
    #    The first guard reads every policy, and fails if one is invalid.
    with Store(Source.folder(folder)) as store:
        store.on_change(told)
        with store.guard(Mode.ENFORCE) as guard, Client(options(guard.hook)) as client:
            # [/store]
            make(client, guard)

            # 2. A new version, which also refuses ChaCha20: in force at the
            #    next refresh, and the program has not changed.
            write(folder, first.replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]"))
            store.refresh()
            try:
                made = client.send(symmetric_key(CryptographicAlgorithm.CHACHA20, 256))
                print("the new version did not refuse ChaCha20", file=sys.stderr)
                retire(client, made.unique_identifier)
                return 1
            except Refused as refused:
                print(f"refused, as the new version says: {refused.message}")

            # 3. A version with a mistake: reported, and the previous one stays.
            write(folder, first.replace("[DES, 3DES, RC4]", "[DES, 3DES, Rc4]"))
            store.refresh()
            make(client, guard)
            return 0


def main() -> int:
    first = SAMPLE.read_text()
    # The folder the policies are kept in; a real program is given one.
    with tempfile.TemporaryDirectory(prefix="kmipkit-example-policies") as folder:
        write(Path(folder), first)
        return run(Path(folder), first)


if __name__ == "__main__":
    sys.exit(main())
