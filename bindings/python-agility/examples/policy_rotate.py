"""A key asked for by its name, rotated, and the inventory: the program keeps
the identifier of the key with what it encrypts, so what was encrypted before
the rotation is still read. It destroys at the end only the two keys it made.
The server is named as for every example (_common.py).

    python policy_rotate.py
"""

from __future__ import annotations

import sys

from _common import options, retire, unique_name
from kmipkit import Client, CryptographicParameters, Id
from kmipkit.constants import BlockCipherMode, CryptographicAlgorithm, State

from kmipkit_agility import Guard, Mode, Policy, Rules

ORDERS = """\
format: 1
name: orders
recipes:
  orders-dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
      Cryptographic Usage Mask: [Encrypt, Decrypt]
rules:
  - rule: aes-only
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Algorithm
    allow: AES
"""


def shown(state: State | int | None) -> str:
    return state.name if isinstance(state, State) else f"not known ({state})"


def example(client: Client, guard: Guard, name: str, mine: list[str | Id]) -> None:
    """`mine` receives each key made, for `main` to destroy."""
    # [rotate]
    # A key is made Pre-Active: the program activates it, once.
    mine.append(guard.create_key(client, "orders-dek", name).unique_identifier)
    client.activate(mine[0])

    # The key in use, by its name. What is kept is the identifier of the key
    # with the data, not the name: the name will lead to another key.
    key = guard.key(client, name)
    order = b"order 1: 3 pens"
    gcm = CryptographicParameters(
        block_cipher_mode=BlockCipherMode.GCM,
        iv_length=96,  # in bits
        tag_length=16,  # in bytes: GCM needs both
        cryptographic_algorithm=CryptographicAlgorithm.AES,
    ).to_item()
    # To encrypt, the server makes the IV, and returns it.
    gcm_random_iv = CryptographicParameters(
        block_cipher_mode=BlockCipherMode.GCM,
        iv_length=96,  # in bits
        tag_length=16,  # in bytes: GCM needs both
        cryptographic_algorithm=CryptographicAlgorithm.AES,
        random_iv=True,
    ).to_item()
    encrypted = client.encrypt(key, order, cryptographic_parameters=gcm_random_iv)

    # Just made, it is not due: nothing happens.
    due = guard.rotate_if_due(client, "orders-dek", name)
    print(f"rotated because it was due: {due is not None}")
    if due is not None:
        mine.append(due.created.unique_identifier)

    # New material now, whatever its age.
    rotated = guard.rotate(client, "orders-dek", name)
    mine.append(rotated.created.unique_identifier)
    print(
        f"rotated: the new key is {shown(rotated.state)}, "
        f"the old one {shown(rotated.replaced_state)}"
    )
    # The new key was made all the same: whether the program can go on with
    # it depends on the kind of each problem. !r escapes the server's text.
    for problem in rotated.problems:
        print(f"problem: {problem.kind.value}: {problem.message!r}")
    in_use = guard.key(client, name) == rotated.created.unique_identifier
    print(f"the name leads to the new key: {in_use}")

    # With the identifier kept, what the old key encrypted is still read.
    read = client.decrypt(
        key,
        encrypted.data,
        cryptographic_parameters=gcm,
        iv_counter_nonce=encrypted.iv_counter_nonce,
        authenticated_encryption_tag=encrypted.authenticated_encryption_tag,
    )
    print(f"the old order is read: {read.data == order}")
    # [/rotate]

    # [inventory]
    # Every key this client can see; shown, only those of this example.
    inventory = guard.inventory(client)
    print(f"every page was read: {inventory.complete}")
    for found in inventory.keys:
        if found.unique_identifier not in mine:
            continue
        today = found.today
        rules = "allowed today" if today.rules is Rules.ALLOWED else f"{today.rule}: {today.why!r}"
        print(
            f"{'the new key' if found.names else 'the old key'}, {shown(found.state)}: "
            f"made under {found.made_under.value!r}, {rules}, due: {found.due}"
        )
    # The same inventory as a CycloneDX CBOM, for tools that read one.
    cyclonedx_16 = '"specVersion": "1.6"' in inventory.cbom()
    print(f"the CBOM is CycloneDX 1.6: {cyclonedx_16}")
    # [/inventory]


def main() -> int:
    mine: list[str | Id] = []
    with (
        Policy.from_yaml(ORDERS) as policy,
        Guard(policy, Mode.ENFORCE) as guard,
        Client(options(guard.hook)) as client,
    ):
        try:
            example(client, guard, unique_name("orders"), mine)
        finally:
            for key in mine:
                retire(client, key)
    return 0


if __name__ == "__main__":
    sys.exit(main())
