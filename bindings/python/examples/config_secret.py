"""A setting of a program that comes from the KMS: the configuration has the
name of the secret (`name=database-password`) and the program reads its value
once, when it starts. If it cannot be read, the program does not start.

Copy `secret`. The rest registers a secret to read, and destroys it at the
end. docs/config-secrets.md says what to look after.

    python config_secret.py
"""

from __future__ import annotations

import dataclasses
import sys

from _common import retire, run, unique_name

from kmipkit import Client, Id, KeyBlock, SecretData
from kmipkit.constants import KeyFormatType, SecretDataType, State, Tag


# [secret]
def secret(client: Client, reference: str) -> str:
    """The text of the secret `reference` names: `name=NAME`, or a Unique
    Identifier. Raises if there is not exactly one, if it was revoked, if its
    state cannot be read, if it is empty or if it is not text; no message has
    the value."""
    identifier: Id | str = reference
    if reference.startswith("name="):
        located = client.locate(name=reference.removeprefix("name="))
        found = located.unique_identifiers or ()
        # A server may give the first alone, and say how many there are.
        count = max(1, located.located_items or 1) if len(found) == 1 else len(found)
        if count != 1:
            raise LookupError(f"{reference}: the KMS has {count} objects with that name")
        identifier = found[0]
    read = client.get_attributes(identifier, attribute_references=[Tag.STATE])
    # Set apart, and not an error, with UnreadableAttributes.KEEP or a profile that has it.
    if any(item.tag == Tag.STATE for item in read.unread_attributes):
        raise LookupError(f"{reference}: its state cannot be read")
    state = read.attributes.get(Tag.STATE)
    if state is not None and state.get_enumeration() not in (State.PRE_ACTIVE, State.ACTIVE):
        raise LookupError(f"{reference}: it was revoked or destroyed")
    value = client.get(identifier).object
    if value.tag != Tag.SECRET_DATA:
        raise LookupError(f"{reference}: it is not a Secret Data")
    try:
        text = value.key_bytes(client.version).decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{reference}: it is not text in UTF-8") from None
    if not text:
        raise ValueError(f"{reference}: it is empty")
    return text
    # [/secret]


@dataclasses.dataclass
class Settings:
    database_user: str
    # Not in the repr, so not in a log of the settings either.
    database_password: str = dataclasses.field(repr=False)


def example(client: Client) -> None:
    name = unique_name("database-password")
    key_block = KeyBlock(KeyFormatType.OPAQUE, b"correct horse")
    identifier = str(
        client.register(
            SecretData(SecretDataType.PASSWORD, key_block).to_item(), name=name
        ).unique_identifier
    )
    try:
        settings = Settings("app", secret(client, f"name={name}"))
        print(f"{settings}, and a password of {len(settings.database_password)} characters")
        try:
            secret(client, f"name={name}-of-another-program")
        except LookupError as missing:
            print(f"the program would not start: {str(missing).rpartition(': ')[2]}")
        else:
            sys.exit("a secret that is not there was read")
    finally:
        retire(client, identifier)


if __name__ == "__main__":
    sys.exit(run(example))
