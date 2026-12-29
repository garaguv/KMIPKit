# Create User (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

An object that stands for who uses the server, with its name and, by a
*Credential Link*, what it authenticates with. It is new in KMIP 3.0:
before, users are managed outside KMIP.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.create_user` |
| Request | `CreateUserRequest` |
| Response | `CreateUserResponse` |

<!-- /generated -->

## Basic example

Creates a user with a name, who enters with a credential the server already
has ([Create Credential](create-credential.md)).

```python
from kmipkit import Attributes, Id, Item
from kmipkit.constants import Tag


def create_user(name: str, credential_id: str) -> str | Id:
    created = client.create_user(
        attributes=Attributes()
        .add_name(name)
        .add_item(Item.reference(Tag.CREDENTIAL_LINK, credential_id))
    )
    return created.unique_identifier
```

## Advanced example

Registers a new service: its password, its user and its group, in the order
in which each one needs the one before. If a step fails, what was made is
removed, so that no credential is left without an owner.

```python
from kmipkit import Attributes, Id, Item, KmipError, RevocationReason
from kmipkit.constants import CredentialType, RevocationReasonCode, Tag


def add_service(name: str, password: str) -> tuple[str | Id, str | Id]:
    """The user and the group. `password` comes from your store of secrets."""
    made: list[str | Id] = []
    try:
        credential = client.create_credential(
            credential_type=CredentialType.PASSWORD,
            credential=Item.structure(Tag.PASSWORD_CREDENTIAL, Item.text(Tag.PASSWORD, password)),
        ).unique_identifier
        made.append(credential)

        group = client.create_group(attributes=Attributes().add_name(f"{name}-group"))
        made.append(group.unique_identifier)

        user = client.create_user(
            attributes=Attributes()
            .add_name(name)
            .add_item(Item.reference(Tag.CREDENTIAL_LINK, str(credential)))
            .add_item(Item.reference(Tag.GROUP_LINK, str(group.unique_identifier)))
        )
        return user.unique_identifier, group.unique_identifier
    except KmipError:
        reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION, "not finished")
        for identifier in reversed(made):
            try:
                client.retire(identifier, reason.to_item())
            except KmipError as error:
                print(f"remove {identifier} by hand: {error.message}")
        raise
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `attributes` | `Attributes \| None` | *Attributes* of the new object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: making users is for administrators.
- **A user without a credential** cannot authenticate: make the credential first.

## Related

[Create Credential](create-credential.md), [Create Group](create-group.md), [Deactivate](deactivate.md), [Destroy](destroy.md).

<!-- /generated -->
