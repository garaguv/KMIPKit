"""Which policies each key was made under: the guard writes them in the key
(Application Specific Information, namespace kmipkit-agility), the program
reads them back, and a Locate by the same text finds every key made under
the same versions. The policy is docs/agility/samples/payments.yaml.

    python policy_tag.py
"""

from __future__ import annotations

import sys

from _common import SAMPLE, options, retire, unique_name
from kmipkit import Attributes, Client, Id, Item
from kmipkit.constants import Tag, UnreadableAttributes

from kmipkit_agility import TAG_NAMESPACE, Guard, Mode, Policy


# [read]
def mark(client: Client, key: str | Id) -> str | None:
    """The mark of a key, as the server keeps it; None if it has none. A key
    may have several Application Specific Information, each of a namespace:
    the guard's is one."""
    answer = client.get_attributes(key, attribute_references=[Tag.APPLICATION_SPECIFIC_INFORMATION])
    assert answer.attributes is not None
    for information in answer.attributes.get_all(Tag.APPLICATION_SPECIFIC_INFORMATION):
        namespace = information.child(Tag.APPLICATION_NAMESPACE)
        data = information.child(Tag.APPLICATION_DATA)
        if namespace is not None and namespace.get_text() == TAG_NAMESPACE and data is not None:
            return data.get_text()
    return None


# [/read]


def example(client: Client, key: str | Id) -> int:
    found_mark = mark(client, key)
    if found_mark is None:
        print("the key has no mark", file=sys.stderr)
        return 1
    print(f"{key} was made under {found_mark!r}")
    # [locate]
    # Every key made under the same versions, by recipe.
    information = Item.structure(
        Tag.APPLICATION_SPECIFIC_INFORMATION,
        Item.text(Tag.APPLICATION_NAMESPACE, TAG_NAMESPACE),
        Item.text(Tag.APPLICATION_DATA, found_mark),
    )
    located = client.locate(attributes=Attributes().add_item(information))
    found = list(located.unique_identifiers or ())
    print(f"a Locate by it finds {len(found)} key(s), {key} among them: {key in found}")
    # [/locate]
    return 0


def main() -> int:
    with Policy.from_file(SAMPLE) as policy, Guard(policy, Mode.ENFORCE) as guard:
        print(f'policy "{policy.name}", version {policy.version}, serial {policy.serial}')
        settings = options(guard.hook)
        # An attribute the library cannot read, which a server may send with
        # the one asked for, is kept apart: it does not hide the mark.
        settings.unreadable_attributes = UnreadableAttributes.KEEP
        with Client(settings) as client:
            key = guard.create_key(client, "payments-dek", unique_name("dek")).unique_identifier
            try:
                return example(client, key)
            finally:
                retire(client, key)


if __name__ == "__main__":
    sys.exit(main())
