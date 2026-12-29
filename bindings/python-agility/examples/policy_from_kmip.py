"""Keep a policy on a KMIP server, as an Opaque Object found by its name,
and replace it: the store reads it from there, and puts the new object in
force at its next refresh. The program never reads the policy itself. The
policy is docs/agility/samples/payments.yaml, with another name; the server
keeps the keys too, and needs a client certificate (KMIP_CERT, KMIP_KEY).

    python policy_from_kmip.py
"""

from __future__ import annotations

import sys

from _common import SAMPLE, options, required, retire, symmetric_key, unique_name, variable
from kmipkit import Client, Id, Item, Refused
from kmipkit.constants import CryptographicAlgorithm, Tag, UnreadableAttributes

from kmipkit_agility import ChangeKind, Connection, Mode, Source, Store

#: The Opaque Data Type the policies are kept with: the specification defines
#: none, so one of the extension range.
POLICY_DATA_TYPE = 0x80000001


# [publish]
def publish(admin: Client, name: str, text: str) -> str | Id:
    """Keeps `text` on the server as an Opaque Object named `name`."""
    policy = Item.structure(
        Tag.OPAQUE_OBJECT,
        Item.enumeration(Tag.OPAQUE_DATA_TYPE, POLICY_DATA_TYPE),
        Item.bytes(Tag.OPAQUE_DATA_VALUE, text.encode()),
    )
    return admin.register(policy, name=name).unique_identifier


def retire_policy(admin: Client, identifier: str | Id, name: str) -> None:
    """Removes the object, once its Get Attributes says it is named `name`:
    never an object of someone else's."""
    answer = admin.get_attributes(identifier, attribute_references=[Tag.NAME])
    if answer.attributes is not None and answer.attributes.name == name:
        retire(admin, identifier)
    else:
        print(f"{identifier} is not named {name!r}: left as it is", file=sys.stderr)


# [/publish]


# [store]
def open_store(name: str) -> Store:
    """A store that reads the policy `name` from the server, with a
    connection of its own. Without every=..., the program says when to
    refresh."""
    server = Connection(
        variable("KMIP_HOST") or "localhost",
        port=int(variable("KMIP_PORT") or 5696),
        ca_file=variable("KMIP_CA"),
        certificate_file=required("KMIP_CERT"),
        key_file=required("KMIP_KEY"),
    )
    return Store(Source.kmip(server, [name]))


# [/store]


def example(admin: Client, name: str, first: str, kept: list[str | Id]) -> int:
    """`kept` has the object of the policy on the server, which the caller
    removes."""
    kept.append(publish(admin, name, first))
    with (
        open_store(name) as store,
        store.guard(Mode.ENFORCE) as guard,
        Client(options(guard.hook)) as client,
    ):
        print(f"the store read the policy from the object {kept[0]}")
        key = guard.create_key(client, "payments-dek", unique_name("dek"))
        print(f"made {key.unique_identifier} as the recipe payments-dek says")
        retire(client, key.unique_identifier)

        # [replace]
        # The new version, which also refuses ChaCha20. Names are unique on a
        # server, so the old object is removed first, then the new one added.
        # A refresh in between finds no policy, and keeps the version in force
        # (or refuses, with Unavailable.REFUSE) until the next.
        second = first.replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]")
        retire_policy(admin, kept.pop(), name)
        kept.append(publish(admin, name, second))
        for change in store.refresh():
            print(f"the store says of the policy: {ChangeKind(change.kind).name}")
        try:
            made = client.send(symmetric_key(CryptographicAlgorithm.CHACHA20, 256))
            print("the new version did not refuse ChaCha20", file=sys.stderr)
            retire(client, made.unique_identifier)
            return 1
        except Refused as refused:
            print(f"refused, as the new version says: {refused.message}")
            return 0
        # [/replace]


def main() -> int:
    # The policy's name is the object's: unique to this run here.
    name = unique_name("policy")
    first = SAMPLE.read_text().replace("name: payments", f"name: {name}")
    # The client that keeps the policies on the server: in a real deployment,
    # whoever administers them. An attribute it cannot read is kept as it
    # came, so that the Name of an object can be checked on any server before
    # it is removed.
    settings = options()
    settings.unreadable_attributes = UnreadableAttributes.KEEP
    kept: list[str | Id] = []
    with Client(settings) as admin:
        try:
            return example(admin, name, first, kept)
        finally:
            for identifier in kept:
                retire_policy(admin, identifier, name)


if __name__ == "__main__":
    sys.exit(main())
