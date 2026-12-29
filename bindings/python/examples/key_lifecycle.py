"""The life of a key: create it, find it by name, put it in use, rotate it,
retire it and destroy it.

A key on a KMIP server has a *state*. It is created Pre-Active (nobody can
use it yet), becomes Active, and is revoked (Deactivated or Compromised)
when it is retired. KMIP destroys an object only in the Pre-Active or
Deactivated state (KMIP 2.1 §6.1.15), and a Compromised one becomes
Destroyed Compromised (the state model, §4.57), so an Active key is revoked
first: that works with every server. The library does not check the state;
the server does.

Each call is a shortcut of the Rust client (`client.create_aes_key(256)`,
`client.activate(key)`...), with the same name and arguments
(docs/python/shortcuts.md).

    python key_lifecycle.py
"""

from __future__ import annotations

import sys

from _common import name_of, retire, revocation_reason, run, unique_name

from kmipkit import Client, Id
from kmipkit.constants import CryptographicUsageMask, Tag


def print_state(client: Client, key: str | Id) -> None:
    # Ask for the attributes wanted, by tag (Rust's `.attribute(Tag::State)`);
    # without any, the server returns all of them.
    read = client.get_attributes(key, attribute_references=[Tag.STATE])
    state = read.attributes.get(Tag.STATE)
    if state is not None:
        print(f"state: {name_of(Tag.STATE, state.get_enumeration() or 0)}")


def example(client: Client) -> None:
    name = unique_name("lifecycle")
    # The two keys of this example; None until the server has made them.
    key: str | Id | None = None
    rotated: str | Id | None = None
    try:
        # 1. Create. The server makes the key; it never has to leave it. The
        #    usage mask says what the key may do, and the server refuses the
        #    rest. `create_aes_key` puts the algorithm and the length in the
        #    attributes, then the name and the usage mask.
        created = client.create_aes_key(
            256,
            name=name,
            usage=CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
        )
        key = created.unique_identifier
        print(f"created {key}")

        # 2. Find it again. A program usually keeps the name, not the
        #    identifier the server chose. Locate takes the attributes the
        #    objects wanted have: here, the name.
        found = client.locate(name=name)
        for identifier in found.unique_identifiers or ():
            print(f"found by name: {identifier}")

        # 3. Activate: from now on the key can be used.
        client.activate(key)
        print_state(client, key)

        # 4. Rotate: a new key with the same attributes replaces this one.
        #    The server links the two, so the old one can still decrypt old data.
        rotated = client.re_key(key).unique_identifier
        print(f"rotated: {key} is replaced by {rotated}")

        # 5. Retire both. KMIP does not let an Active key be destroyed: it is
        #    taken out of use first. Some servers leave the old key
        #    Deactivated after the Re-key (Cosmian KMS 5.30.0 does), and the
        #    new one may not be Active yet, so `retire` reads the state (Get
        #    Attributes), revokes the key (in KMIP 3.0, deactivates it) only
        #    if it is Active, and then destroys it.
        for identifier in (key, rotated):
            client.retire(identifier, revocation_reason("the example is over"))
            print(f"destroyed {identifier}")
        key = rotated = None
    finally:
        # If something failed on the way, leave nothing behind all the same.
        retire(client, key)
        retire(client, rotated)


if __name__ == "__main__":
    sys.exit(run(example))
