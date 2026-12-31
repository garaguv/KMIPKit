# Query, sent by the server (Python)

<!-- generated: about -->

Part of the [Python guide](../../../python.md): [every operation](../../operations.md).

The library answers by itself, with the operations it accepts from a
server and the object types of the KMIP version. A program can change
the answer, for example to say its name.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `QueryRequest` |
| Response | `QueryResponse` |

<!-- /generated -->

## Basic example

There is nothing to write: a handler without `on_query` already answers
*Query*. This one only cares about the keys it receives.

```python
from kmipkit import Handler
from kmipkit.operations import PutRequest


class Keys(Handler):
    def on_put(self, request: PutRequest) -> None:
        print("received", request.unique_identifier)

    # No on_query: the library says which operations and objects it accepts.


client.serve(Keys())
```

## Advanced example

Says which program is answering, for the administrator of a server with many
clients, and does not offer *Notify*, which this program does not handle.

```python
import dataclasses

from kmipkit import Handler, Item
from kmipkit.constants import Operation, QueryFunction, Tag, Version
from kmipkit.operations import PutRequest, QueryRequest, QueryResponse


class Described(Handler):
    def on_put(self, request: PutRequest) -> None:
        print("received", request.unique_identifier)

    def on_query(
        self, request: QueryRequest, version: Version, response: QueryResponse
    ) -> QueryResponse:
        # `response` is what the library was going to answer.
        if response.operations is not None:
            offered = tuple(one for one in response.operations if one != Operation.NOTIFY)
            response = dataclasses.replace(response, operations=offered)
        if QueryFunction.QUERY_SERVER_INFORMATION in (request.query_functions or ()):
            information = Item.structure(
                Tag.SERVER_INFORMATION,
                Item.text(Tag.SERVER_NAME, "payments-service"),
                Item.text(Tag.SERVER_VERSION, "4.2"),
            )
            response = dataclasses.replace(
                response, vendor_identification="example", server_information=information
            )
        return response


client.serve(Described())
```

Change only what the server asked for: that is what the two `if` are for.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `query_functions` | `Sequence[int] \| None` | *Query Function*, once for each thing asked. Values of `QueryFunction`. |
| `object_groups` | `Item \| None` | *Object Groups*: answer for the members of these groups only. An item with tag `Tag.OBJECT_GROUPS`. |

## What the client answers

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

- **Saying more than is done**: the server will send what the answer lists.
- **Saying what only a server says**: with an *Application Namespace*, a *Defaults Information*, a *Protection Storage Masks* or a *Credential Information* in the answer, the server is told *General Failure* from 2.0.0 on.

## Related

[Put](../server/put.md), [Notify](../server/notify.md), [Discover Versions](../discover-versions.md).

<!-- /generated -->
