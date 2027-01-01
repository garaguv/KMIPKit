# Join Split Key (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The request has the identifiers of the parts, at least as many as the
*Split Key Threshold*, and the type of the object they make. The server
rebuilds it, stores it as a new object and answers with its identifier.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.JoinSplitKey` |
| Request | `JoinSplitKeyRequest` |
| Response | `JoinSplitKeyResponse` |

<!-- /generated -->

## Basic example

Makes the AES key again from its three parts. The server stores the result
as a new object.

```csharp
static Id Join(Client client, IReadOnlyList<Id> parts) =>
    client.Send(new JoinSplitKeyRequest()
        .WithObjectType(ObjectType.SymmetricKey)
        .WithUniqueIdentifiers(parts)
        .WithAttributes(new Attributes()
            .AddMask(Tag.CryptographicUsageMask,
                CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)))
        .UniqueIdentifier!;
```

## Advanced example

Makes a secret again, for example the password of an emergency account, from
enough of its parts. The result has a name, and the parts are destroyed
because the secret is whole again.

```csharp
static Id RecoverSecret(Client client, IReadOnlyList<Id> parts)
{
    Id secret = client.Send(new JoinSplitKeyRequest()
        .WithObjectType(ObjectType.SecretData)
        .WithSecretDataType(SecretDataType.Password)
        .WithUniqueIdentifiers(parts)
        .WithAttributes(new Attributes().AddName("emergency-password")))
        .UniqueIdentifier!;

    // Only once it can be read: without the parts there is no other way back.
    byte[] value = client.KeyBytes(client.Get(secret).Send().Object!);
    if (value.Length == 0)
    {
        throw new InvalidOperationException("the secret came back empty: the parts are kept");
    }
    CryptographicOperations.ZeroMemory(value);

    Item reason = Structures.RevocationReason(
        RevocationReasonCode.CessationOfOperation, $"joined as {secret.Text}");
    foreach (Id part in parts)
    {
        client.Retire(part.Text!, reason).Send();
    }
    return secret;
}
```

Give all the parts there are, not only the ones that were joined, if none of
them must remain.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `ObjectType` | `uint` | **Required.** *Object Type* to create from the parts. Values of `ObjectType`. |
| `UniqueIdentifiers` | `IReadOnlyList<Id>?` | *Unique Identifier* of each part to join; at least the threshold. |
| `SecretDataType` | `uint` | *Secret Data Type*, when the parts form secret data. Values of `SecretDataType`; 0 if absent. |
| `Attributes` | `Attributes?` | *Attributes* of the new object. |
| `ProtectionStorageMasks` | `IReadOnlyList<uint>?` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the new object. |

## What can go wrong

- **Not enough parts**: fewer than the threshold.
- **Parts of different keys**: they are combined only with those made together.
- **The parts have to be on the server**: one that is kept elsewhere is stored first with *Register*.

## Related

[Create Split Key](create-split-key.md), [Register](register.md), [Get](get.md).

<!-- /generated -->
