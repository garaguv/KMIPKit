# Query (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

Each *Query Function* asks for one thing: the operations, the object
types, the name and version of the server, its profiles, its
capabilities, its extensions... The answer has what was asked for and
the server has to say.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.query` |
| Request | `QueryRequest` |
| Response | `QueryResponse` |

<!-- /generated -->

## Basic example

Asks which operations the server has and who made it.

```python
from kmipkit import value_name
from kmipkit.constants import QueryFunction, Tag

answer = client.query(
    query_functions=[QueryFunction.QUERY_OPERATIONS, QueryFunction.QUERY_SERVER_INFORMATION]
)
print("made by:", answer.vendor_identification)
for operation in answer.operations or ():
    print(value_name(Tag.OPERATION, operation) or hex(operation))
```

## Advanced example

Checks at the start that the server has what the program needs, so that it
does not fail in the middle of its work.

```python
from kmipkit import value_name
from kmipkit.constants import ObjectType, Operation, ProfileName, QueryFunction, Tag


def missing(
    operations: set[int], object_types: set[int], profiles: set[int] | None = None
) -> list[str]:
    """What the server does not say it has."""
    answer = client.query(
        query_functions=[
            QueryFunction.QUERY_OPERATIONS,
            QueryFunction.QUERY_OBJECTS,
            QueryFunction.QUERY_PROFILES,
        ]
    )
    named = (item.child(Tag.PROFILE_NAME) for item in answer.profile_information or ())
    has_profiles = {name.get_enumeration() for name in named if name is not None}
    lacks = [
        *((Tag.OPERATION, value) for value in operations - set(answer.operations or ())),
        *((Tag.OBJECT_TYPE, value) for value in object_types - set(answer.object_types or ())),
        *((Tag.PROFILE_NAME, value) for value in (profiles or set()) - has_profiles),
    ]
    return [value_name(tag, value) or hex(value) for tag, value in lacks]


lacks = missing(
    operations={Operation.CREATE, Operation.ENCRYPT, Operation.DECRYPT},
    object_types={ObjectType.SYMMETRIC_KEY},
    profiles={ProfileName.BASELINE_SERVER},
)
if lacks:
    raise SystemExit("the server does not have: " + ", ".join(lacks))
```

Some servers do not say their profiles (Cosmian KMS 5.30.0 gives none), and
a server may list an operation and refuse it to this client (Utimaco ESKM
8.54.9 does with *Obliterate*, in KMIP 3.0). Treat the answer as a help, and
the error of the operation as what counts.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `query_functions` | `Sequence[int] \| None` | *Query Function*, once for each thing asked. Values of `QueryFunction`. |
| `object_groups` | `Item \| Structure \| None` | *Object Groups*: answer for the members of these groups only. KMIP 2.1 client-to-server only (OASIS 2.1 Table 282; removed in 3.0 Table 391). An item with tag `Tag.OBJECT_GROUPS`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `operations` | `tuple[int, ...] \| None` | *Operation*, once for each one supported. Values of `Operation`. |
| `object_types` | `tuple[int, ...] \| None` | *Object Type*, once for each one supported. Values of `ObjectType`. |
| `vendor_identification` | `str \| None` | *Vendor Identification*: who made the server. |
| `server_information` | `Item \| None` | *Server Information*. An item with tag `Tag.SERVER_INFORMATION`. |
| `application_namespaces` | `tuple[str, ...] \| None` | *Application Namespace*, once for each one supported. |
| `extension_information` | `tuple[Item, ...] \| None` | *Extension Information*, once for each extension. Items with tag `Tag.EXTENSION_INFORMATION`. |
| `attestation_types` | `tuple[int, ...] \| None` | *Attestation Type*, once for each one supported. Values of `AttestationType`. |
| `rng_parameters` | `tuple[Item, ...] \| None` | *RNG Parameters*, once for each random number generator. Items with tag `Tag.RNG_PARAMETERS`. |
| `profile_information` | `tuple[Item, ...] \| None` | *Profile Information*, once for each profile. Items with tag `Tag.PROFILE_INFORMATION`. |
| `validation_information` | `tuple[Item, ...] \| None` | *Validation Information*, once for each validation. Items with tag `Tag.VALIDATION_INFORMATION`. |
| `capability_information` | `tuple[Item, ...] \| None` | *Capability Information*. KMIP 2.x allows several; KMIP 3.0 only one from a server. Items with tag `Tag.CAPABILITY_INFORMATION`. |
| `client_registration_methods` | `tuple[int, ...] \| None` | *Client Registration Method*, once for each one supported. Values of `ClientRegistrationMethod`. |
| `defaults_information` | `Item \| None` | *Defaults Information*. An item with tag `Tag.DEFAULTS_INFORMATION`. |
| `protection_storage_masks` | `tuple[int, ...] \| None` | *Protection Storage Masks* the server supports. |
| `credential_information` | `Item \| None` | *Credential Information*. KMIP 3.0. An item with tag `Tag.CREDENTIAL_INFORMATION`. |

## What can go wrong

- **A part is missing**: the server has nothing to say of that function, or does not know it. It is not an error.
- **What it lists and what it does are not always the same**: Utimaco ESKM 8.54.9 lists *Adjust Attribute* and *Set Endpoint Role*, and denies both.

## Related

[Discover Versions](discover-versions.md), [Ping](ping.md).

<!-- /generated -->
