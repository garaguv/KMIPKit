# Re-key Key Pair (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

As *Re-key*, for a pair: the request names the private key, and the
answer has the identifiers of the two new keys. Names pass to the new
pair, and links join each key with the one that replaces it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.ReKeyKeyPair` |
| Request | `ReKeyKeyPairRequest` |
| Response | `ReKeyKeyPairResponse` |

<!-- /generated -->

## Basic example

Replaces a pair, given its private key. The answer has the identifiers of
both new keys.

```csharp
ReKeyKeyPairResponse renewed = client.ReKeyKeyPair(privateKey).Send();
Console.WriteLine($"private key {renewed.PrivateKeyUniqueIdentifier!.Text}");
Console.WriteLine($"public key  {renewed.PublicKeyUniqueIdentifier!.Text}");
```

## Advanced example

Goes from a pair of RSA keys to a longer one, and asks for a certificate for
the new public key. The attributes in the request are the ones that change;
the others are those of the old pair.

```csharp
static Id RenewIdentity(Client client, string privateKey)
{
    ReKeyKeyPairResponse pair = client.Send(new ReKeyKeyPairRequest()
        .WithPrivateKeyUniqueIdentifier(privateKey)
        .WithCommonAttributes(new Attributes().AddInteger(Tag.CryptographicLength, 4096)));

    int length = client.GetAttributes(pair.PublicKeyUniqueIdentifier!)
        .WithAttribute(Tag.CryptographicLength)
        .Send().Attributes!.First(Tag.CryptographicLength)!.IntegerValue!.Value;
    if (length != 4096)
    {
        throw new InvalidOperationException($"the new pair has {length} bits");
    }

    // The old certificate is for the old public key.
    return client.Certify(pair.PublicKeyUniqueIdentifier!)
        .WithAttribute(Item.Enumeration(Tag.CertificateType, CertificateType.X509))
        .WithAttribute(Item.Text(Tag.CertificateSubjectCn, "invoices.example.com"))
        .Send().UniqueIdentifier!;
}
```

A server may refuse to change the length. Then create a new pair with
[Create Key Pair](create-key-pair.md).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `PrivateKeyUniqueIdentifier` | `Id?` | The identifier of the private key of the pair to replace. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `Offset` | `uint?` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new key pair. |
| `CommonAttributes` | `Attributes?` | *Common Attributes*: for both keys. |
| `PrivateKeyAttributes` | `Attributes?` | *Private Key Attributes*. |
| `PublicKeyAttributes` | `Attributes?` | *Public Key Attributes*. |
| `CommonProtectionStorageMasks` | `IReadOnlyList<uint>?` | *Common Protection Storage Masks*: acceptable storage protections for both keys. |
| `PrivateProtectionStorageMasks` | `IReadOnlyList<uint>?` | *Private Protection Storage Masks*. |
| `PublicProtectionStorageMasks` | `IReadOnlyList<uint>?` | *Public Protection Storage Masks*. |

## The response

| Field | Type | What it is |
|---|---|---|
| `PrivateKeyUniqueIdentifier` | `Id?` | *Private Key Unique Identifier* of the new private key. |
| `PublicKeyUniqueIdentifier` | `Id?` | *Public Key Unique Identifier* of the new public key. |

## What can go wrong

- **The certificate is of the old public key**: the new pair needs one of its own (*Certify*).
- **The old public key is still needed** to verify what the old private key signed.
- **The request names the private key**, not the public one.

## Related

[Create Key Pair](create-key-pair.md), [Certify](certify.md), [Re-key](re-key.md), [Re-certify](re-certify.md).

<!-- /generated -->
