# Certify (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The server signs a certificate and stores it; who signs is the server's
to say. The request names a public key of the server or brings a
certificate request (PKCS#10) made elsewhere. The certificate is then
read with *Get*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Certify` |
| Request | `CertifyRequest` |
| Response | `CertifyResponse` |

<!-- /generated -->

## Basic example

A certificate for a public key of the server. The attributes say the type
of the certificate and its subject.

```csharp
Id issued = client.Certify(publicKey)
    .WithAttribute(Item.Enumeration(Tag.CertificateType, CertificateType.X509))
    .WithAttribute(Item.Text(Tag.CertificateSubjectCn, "invoices.example.com"))
    .WithAttribute(Item.Text(Tag.CertificateSubjectO, "Example"))
    .Send().UniqueIdentifier!;

Item obj = client.Get(issued).Send().Object!;
byte[] der = obj.Child(Tag.CertificateValue)!.BytesValue!;
File.WriteAllBytes("invoices.der", der);
```

Servers differ in how they read the subject and in which authority signs.
Some need attributes of their own ([vendors](../vendors.md)).

## Advanced example

A certificate from a request (PKCS#10) made in another machine, whose
private key never leaves it. The link says which key of the server signs.
What the request says, such as its subject, wins over the attributes.

```csharp
static byte[] SignRequest(Client client, byte[] pkcs10, string authorityKey)
{
    // Link in KMIP 2.x, Private Key Link in 3.0.
    Item signer = Item.Link(LinkType.PrivateKeyLink, authorityKey, client.Version);

    Id issued = client.Certify(new CertifyRequest()
        .WithCertificateRequestType(CertificateRequestType.Pkcs10)
        .WithCertificateRequestValue(pkcs10)
        .WithAttributes(new Attributes()
            .AddItem(signer)
            .AddName("partner-certificate"))).UniqueIdentifier!;

    return client.Get(issued).Send().Object!.Child(Tag.CertificateValue)!.BytesValue!;
}
```

KMIP leaves to the server which authority signs when the request does not
say it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the public key or of the certificate request object to certify. If absent, the ID Placeholder is used. |
| `CertificateRequestType` | `uint` | *Certificate Request Type*, if the request carries a certificate request. Values of `CertificateRequestType`; 0 if absent. |
| `CertificateRequestValue` | `byte[]?` | *Certificate Request Value*: the certificate request. |
| `Attributes` | `Attributes?` | *Attributes* for the new certificate. |
| `ProtectionStorageMasks` | `IReadOnlyList<uint>?` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the new certificate. |

## What can go wrong

- **No authority is configured** in the server, or this client may not use it.
- **The subject is missing**: without a certificate request, it goes in the attributes. Eviden KMS (formerly Cosmian KMS) 5.30.0 reads it only from a structure of its own.
- **The request and the attributes disagree**: the certificate request wins.

## Related

[Re-certify](re-certify.md), [Get](get.md), [Validate](validate.md), [Create Key Pair](create-key-pair.md).

<!-- /generated -->
