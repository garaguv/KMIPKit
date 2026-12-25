# Activate (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

Moves an object from the state Pre-Active to Active, with its
*Activation Date* now. Only an Active key encrypts, signs or derives.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Activate` |
| Request | `ActivateRequest` |
| Response | `ActivateResponse` |

<!-- /generated -->

## Basic example

Activates a key. From then on it can be used.

```csharp
client.Activate(key).Send();
uint state = client.GetAttributes(key)
    .WithAttribute(Tag.State)
    .Send().Attributes!.First(Tag.State)!.EnumerationValue!.Value;
Console.WriteLine(Kmip.ValueName(Tag.State, state));      // Active
```

The answer has only the identifier. Reading the *State* is not needed: if
the server cannot activate the key, `Send` throws.

## Advanced example

Creates a key and activates it in one message. This saves an exchange with
the server, and *Undo* asks it not to leave a key nobody can use if the
second step fails.

```csharp
static string CreateActiveKey(Client client, string name)
{
    using Batch batch = client.Batch();
    batch.WithOnError(BatchErrorContinuationOption.Undo);
    Receipt<CreateResponse> created = batch.Add(client.CreateAesKey(256)
        .WithName(name)
        .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
        .Request);
    // The object of the request before this one.
    Receipt<ActivateResponse> activated = batch.Add(
        client.Activate(Id.Placeholder(UniqueIdentifier.IdPlaceholder)).Request);

    BatchResults results = batch.Send();
    results.Get(activated);                   // throws if it was refused
    return results.Get(created).UniqueIdentifier!.Text!;
}
```

A key can also be created with an *Activation Date*
([Create](create.md#advanced-example)), without *Activate*. A key pair is
two objects, and each one is [activated
apart](create-key-pair.md#advanced-example).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object to activate. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object. |

## What can go wrong

- **It is not Pre-Active**: an object is activated once, and KMIP allows it only in that state.
- **A pair is two objects**: the private and the public key are activated each on its own.

## Related

[Create](create.md), [Encrypt](encrypt.md), [Revoke](revoke.md), [Destroy](destroy.md).

<!-- /generated -->
