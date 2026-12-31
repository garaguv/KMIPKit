"""A rule for the keys the program asks the server to create, in one place: a
function that sees each request before it leaves (`Options.request_hook`).
This one refuses a *Create* of any algorithm but AES, or of none, and every
*Create Key Pair*, and puts the key of a *Create* in a group when the
program did not name one. *Register*, *Import*, *Derive Key*, *Re-key*,
*Re-key Key Pair*, *Create Split Key* and *Join Split Key* also make keys,
and it lets them through: a rule that has to be complete looks at them too.

    python request_hook.py
"""

from __future__ import annotations

import sys

from _common import name_of, options, report, retire

from kmipkit import Attributes, Client, Fill, Item, KmipError, Refuse, Refused, Verdict, operations
from kmipkit.constants import (
    CryptographicAlgorithm,
    ItemType,
    KeyPurpose,
    ObjectType,
    Operation,
    Tag,
)

# The group the rule puts new keys in.
GROUP = "kmipkit-example-by-policy"


def with_group(item: Item) -> Item:
    """A copy of `item` with the group in every Attributes that has none."""
    if item.type != ItemType.STRUCTURE:
        return item
    copy = Item.structure(item.tag, *(with_group(child) for child in item))
    if item.tag == Tag.ATTRIBUTES and item.child(Tag.OBJECT_GROUP) is None:
        copy.add(Item.text(Tag.OBJECT_GROUP, GROUP))
    return copy


def policy(message: Item) -> Verdict:
    """The rule: given every request message (without the credentials of
    its header), returns Send() to send it as it is, Refuse to refuse it, or
    Fill with the message to send instead. A batch is one message: every
    request in it is looked at. The message is a copy: changing it changes
    nothing, only what is returned counts."""
    filled = Item.structure(message.tag)
    for item in message:
        child = item.child(Tag.OPERATION)
        operation = None if child is None else child.get_enumeration()
        if operation == Operation.CREATE_KEY_PAIR:
            return Refuse("key pairs are not allowed, only AES keys")
        if operation != Operation.CREATE:
            filled.add(item)
            continue
        algorithm = item.find(Tag.CRYPTOGRAPHIC_ALGORITHM)
        if algorithm is None:
            return Refuse("the request does not say the algorithm: only AES is allowed")
        if algorithm.get_enumeration() != CryptographicAlgorithm.AES:
            # Refused, not changed: the program asked for this algorithm.
            named = name_of(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm.get_enumeration() or 0)
            return Refuse(f"{named} keys are not allowed, only AES")
        filled.add(with_group(item))
    return Fill(filled)


def example(client: Client) -> None:
    # 1. A key the rule lets through, filled with the group. What would be
    #    sent shows it, without sending anything.
    request = operations.CreateRequest(
        object_type=ObjectType.SYMMETRIC_KEY,
        attributes=Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
    )
    if GROUP in client.preview_request(request):
        print(f"the request carries the group {GROUP}, which the program did not write")
    key = client.send(request).unique_identifier
    print(f"created {key}")
    try:
        # 2. A key the rule refuses: nothing reaches the server.
        try:
            refused = client.create_symmetric_key(
                CryptographicAlgorithm.TRIPLE_DES, 192, KeyPurpose.ENCRYPT
            )
            print("the rule let a Triple DES key through", file=sys.stderr)
            retire(client, refused.unique_identifier)
        except Refused as error:
            print(f"refused: {error.message}")

        # 3. Without the rule, requests go as the program wrote them.
        client.set_request_hook(None)
    finally:
        retire(client, key)
    print(f"destroyed {key}")


def main() -> int:
    # Given where the client is made: every request of this client, and of
    # every client of a pool made with these options, passes through it.
    settings = options()
    settings.request_hook = policy
    try:
        with Client(settings) as client:
            example(client)
    except KmipError as error:
        return report(error)
    return 0


if __name__ == "__main__":
    sys.exit(main())
