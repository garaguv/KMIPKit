# Query, sent by the server (C#)

<!-- generated: about -->

Part of the [C# guide](../../../csharp.md): [every operation](../../operations.md).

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

There is nothing to write. A handler without `OnQuery` answers with the
operations the library accepts from a server and the object types of the
KMIP version.

```csharp
Handler onlyPut = new Handler()
    .OnPut(put => Console.WriteLine($"put {put.UniqueIdentifier?.Text}"));
ServeEnd end = client.Serve(onlyPut);   // a Query is answered here
Console.WriteLine($"the connection ended: {end}");
```

## Advanced example

The client says who it is, and says only what it does: this one takes new
keys but has no use for a *Notify*. `OnQuery` gets the answer of the library
and returns the one to send.

```csharp
static Handler PresentingItself(Action<PutRequest> store) =>
    new Handler()
        .OnPut(store)
        .OnQuery((query, version, answer) =>
        {
            IReadOnlyList<uint> asked = query.QueryFunctions ?? [];
            QueryResponse mine = answer;
            if (asked.Contains(QueryFunction.QueryOperations) && answer.Operations is not null)
            {
                var operations = answer.Operations.Where(op => op != Operation.Notify).ToList();
                mine = mine.WithOperations(operations);
            }
            if (asked.Contains(QueryFunction.QueryObjects))
            {
                mine = mine.WithObjectTypes([ObjectType.SymmetricKey]);
            }
            if (asked.Contains(QueryFunction.QueryServerInformation))
            {
                mine = mine.WithVendorIdentification("Example backups 2.4");
            }
            return mine;
        });
```

Each `With...` method returns a copy of the answer with one field changed.

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `QueryFunctions` | `IReadOnlyList<uint>?` | *Query Function*, once for each thing asked. Values of `QueryFunction`. |
| `ObjectGroups` | `Item?` | *Object Groups*: answer for the members of these groups only. An item with tag `Tag.ObjectGroups`. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `Operations` | `IReadOnlyList<uint>?` | *Operation*, once for each one supported. Values of `Operation`. |
| `ObjectTypes` | `IReadOnlyList<uint>?` | *Object Type*, once for each one supported. Values of `ObjectType`. |
| `VendorIdentification` | `string?` | *Vendor Identification*: who made the server. |
| `ServerInformation` | `Item?` | *Server Information*. An item with tag `Tag.ServerInformation`. |
| `ApplicationNamespaces` | `IReadOnlyList<string>?` | *Application Namespace*, once for each one supported. |
| `ExtensionInformation` | `IReadOnlyList<Item>?` | *Extension Information*, once for each extension. Items with tag `Tag.ExtensionInformation`. |
| `AttestationTypes` | `IReadOnlyList<uint>?` | *Attestation Type*, once for each one supported. Values of `AttestationType`. |
| `RngParameters` | `IReadOnlyList<Item>?` | *RNG Parameters*, once for each random number generator. Items with tag `Tag.RngParameters`. |
| `ProfileInformation` | `IReadOnlyList<Item>?` | *Profile Information*, once for each profile. Items with tag `Tag.ProfileInformation`. |
| `ValidationInformation` | `IReadOnlyList<Item>?` | *Validation Information*, once for each validation. Items with tag `Tag.ValidationInformation`. |
| `CapabilityInformation` | `IReadOnlyList<Item>?` | *Capability Information*. KMIP 2.x allows several; KMIP 3.0 only one from a server. Items with tag `Tag.CapabilityInformation`. |
| `ClientRegistrationMethods` | `IReadOnlyList<uint>?` | *Client Registration Method*, once for each one supported. Values of `ClientRegistrationMethod`. |
| `DefaultsInformation` | `Item?` | *Defaults Information*. An item with tag `Tag.DefaultsInformation`. |
| `ProtectionStorageMasks` | `IReadOnlyList<uint>?` | *Protection Storage Masks* the server supports. |
| `CredentialInformation` | `Item?` | *Credential Information*. KMIP 3.0. An item with tag `Tag.CredentialInformation`. |

## What can go wrong

- **Saying more than is done**: the server will send what the answer lists.
- **Saying what only a server says**: with an *Application Namespace*, a *Defaults Information*, a *Protection Storage Masks* or a *Credential Information* in the answer, the server is told *General Failure* from 1.7.0 on.

## Related

[Put](../server/put.md), [Notify](../server/notify.md), [Discover Versions](../discover-versions.md).

<!-- /generated -->
