# Query, sent by the server (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../../node.md): [every operation](../../operations.md).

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

There is nothing to write: a handler without `onQuery` already answers
*Query*. This one only cares about the keys it receives.

```ts
// No onQuery: the library says which operations and objects it accepts.

await client.serve({
  onPut(request) {
    console.log('received', request.uniqueIdentifier);
  },
});
```

## Advanced example

Says which program is answering, for the administrator of a server with many
clients, and does not offer *Notify*, which this program does not handle.

```ts
import { Item, Operation, QueryFunction, QueryResponse, Tag } from 'kmipkit';

await client.serve({
  onPut({ uniqueIdentifier }) {
    console.log('received', uniqueIdentifier);
  },
  onQuery(request, version, response) {
    const operations =
      response.operations?.filter((one) => one !== Operation.NOTIFY) ?? null;
    if (!request.queryFunctions?.includes(QueryFunction.QUERY_SERVER_INFORMATION)) {
      return new QueryResponse({ ...response, operations });
    }
    const serverInformation = Item.structure(
      Tag.SERVER_INFORMATION,
      Item.text(Tag.SERVER_NAME, 'payments-service'),
      Item.text(Tag.SERVER_VERSION, '4.2'),
    );
    return new QueryResponse({
      ...response,
      operations,
      vendorIdentification: 'example',
      serverInformation,
    });
  },
});
```

Change only what the server asked for: `operations` stays `null` if it did
not ask for them, and the `if` leaves out the server information if it did
not ask for that.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `queryFunctions` | `readonly QueryFunction[]` | *Query Function*, once for each thing asked. Values of `QueryFunction`. |
| `objectGroups` | `Item \| Given<types.ObjectGroups>` | *Object Groups*: answer for the members of these groups only. An item with tag `Tag.OBJECT_GROUPS`. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `operations` | `readonly Operation[] \| null` | *Operation*, once for each one supported. Values of `Operation`. |
| `objectTypes` | `readonly ObjectType[] \| null` | *Object Type*, once for each one supported. Values of `ObjectType`. |
| `vendorIdentification` | `string \| null` | *Vendor Identification*: who made the server. |
| `serverInformation` | `Item \| null` | *Server Information*. An item with tag `Tag.SERVER_INFORMATION`. |
| `applicationNamespaces` | `readonly string[] \| null` | *Application Namespace*, once for each one supported. |
| `extensionInformation` | `readonly Item[] \| null` | *Extension Information*, once for each extension. Items with tag `Tag.EXTENSION_INFORMATION`. |
| `attestationTypes` | `readonly AttestationType[] \| null` | *Attestation Type*, once for each one supported. Values of `AttestationType`. |
| `rngParameters` | `readonly Item[] \| null` | *RNG Parameters*, once for each random number generator. Items with tag `Tag.RNG_PARAMETERS`. |
| `profileInformation` | `readonly Item[] \| null` | *Profile Information*, once for each profile. Items with tag `Tag.PROFILE_INFORMATION`. |
| `validationInformation` | `readonly Item[] \| null` | *Validation Information*, once for each validation. Items with tag `Tag.VALIDATION_INFORMATION`. |
| `capabilityInformation` | `readonly Item[] \| null` | *Capability Information*. KMIP 2.x allows several; KMIP 3.0 only one from a server. Items with tag `Tag.CAPABILITY_INFORMATION`. |
| `clientRegistrationMethods` | `readonly ClientRegistrationMethod[] \| null` | *Client Registration Method*, once for each one supported. Values of `ClientRegistrationMethod`. |
| `defaultsInformation` | `Item \| null` | *Defaults Information*. An item with tag `Tag.DEFAULTS_INFORMATION`. |
| `protectionStorageMasks` | `readonly number[] \| null` | *Protection Storage Masks* the server supports. |
| `credentialInformation` | `Item \| null` | *Credential Information*. KMIP 3.0. An item with tag `Tag.CREDENTIAL_INFORMATION`. |

## What can go wrong

- **Saying more than is done**: the server will send what the answer lists.
- **Saying what only a server says**: with an *Application Namespace*, a *Defaults Information*, a *Protection Storage Masks* or a *Credential Information* in the answer, the server is told *General Failure* from 1.7.0 on.

## Related

[Put](../server/put.md), [Notify](../server/notify.md), [Discover Versions](../discover-versions.md).

<!-- /generated -->
