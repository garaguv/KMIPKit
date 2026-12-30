# Register (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

For a key, a certificate, a secret or any other object made elsewhere:
the request has the object itself and its attributes, and the answer its
*Unique Identifier*. From then on it is an object of the server like one
made by *Create*.

The server gives the identifier. To keep the one the object had in
another server, with every attribute as it was, use *Import*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Register` |
| Request | `RegisterRequest` |
| Response | `RegisterResponse` |

<!-- /generated -->

## Basic example

Stores an AES-256 key the program already has, in `material`. `Register`
reads the type of the object from the object.

```csharp
static Id RegisterKey(Client client, byte[] material)
{
    Item managed = Structures.SymmetricKey(Structures.KeyBlock(
        KeyFormatType.Raw, material, CryptographicAlgorithm.Aes, 256));
    return client.Register(managed)
        .WithName("partner-key")
        .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
        .Send().UniqueIdentifier!;
}
```

The program still has its copy of the key. Overwrite the array with zeros
when it is no longer needed ([secrets](../safety.md#secrets)).

## Advanced example

A certificate and its private key, read from two DER files: what a program
does to move the identity of a service from the disk to the server. The key
is in PKCS#8, not encrypted.

```csharp
static void RegisterIdentity(Client client, string certificateFile, string keyFile)
{
    Id certificate = client.Register(
            Structures.Certificate(CertificateType.X509, File.ReadAllBytes(certificateFile)))
        .WithName("web-certificate")
        .Send().UniqueIdentifier!;

    byte[] pkcs8 = File.ReadAllBytes(keyFile);
    try
    {
        Item managed = Structures.PrivateKey(Structures.KeyBlock(
            KeyFormatType.Pkcs8, pkcs8, CryptographicAlgorithm.Rsa, 3072));
        Id privateKey = client.Register(managed)
            .WithName("web-key")
            .WithUsage(CryptographicUsageMask.Sign)
            .WithAttribute(Item.Bool(Tag.Sensitive, true))
            .Send().UniqueIdentifier!;
        Console.WriteLine($"certificate {certificate.Text}, key {privateKey.Text}");
    }
    finally
    {
        CryptographicOperations.ZeroMemory(pkcs8);
    }
}
```

The algorithm and the length given with the key must be those of the key in
the file.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `ObjectType` | `uint` | **Required.** *Object Type* of the object. Values of `ObjectType`. |
| `Attributes` | `Attributes?` | *Attributes* to give the object. |
| `Object` | `Item?` | **Required.** The object. An item whose tag is the type of the object. |
| `ProtectionStorageMasks` | `IReadOnlyList<uint>?` | *Protection Storage Masks*: the acceptable ways of protecting the object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object registered. |

## What can go wrong

- **The object and its attributes disagree**: the algorithm and the length are in the object and in the attributes, and they have to be the same.
- **The key crosses the network**, protected by TLS alone. To protect it further, register it wrapped by a key both ends have.
- **The type is refused**: not every server stores every object type, or every *Key Format Type* (Eviden KMS 5.30.0, formerly Cosmian KMS, stores no *Certificate Request*). *Query* says which types it has.

## Related

[Import](import.md), [Get](get.md), [Create](create.md), [Activate](activate.md).

<!-- /generated -->
