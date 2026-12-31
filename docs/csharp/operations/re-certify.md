# Re-certify (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The server issues a new certificate for the key of an existing one, with
its name, and links each to the other. The old one stays until it is
revoked or expires.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.ReCertify` |
| Request | `ReCertifyRequest` |
| Response | `ReCertifyResponse` |

<!-- /generated -->

## Basic example

Renews a certificate for the same public key. The answer has the identifier
of the new one.

```csharp
Id renewed = client.Send(new ReCertifyRequest().WithUniqueIdentifier(certificate)).UniqueIdentifier!;
byte[] der = client.Get(renewed).Send().Object!.Child(Tag.CertificateValue)!.BytesValue!;
Console.WriteLine($"renewed as {renewed.Text}, {der.Length} bytes");
```

## Advanced example

Renews a certificate some days before it ends, so that the new one starts to
be valid later: the *Offset* says how many seconds after now. Then, from any
old certificate, the links lead to the one in use.

```csharp
static Id RenewFor(Client client, string certificate, TimeSpan startsIn) =>
    client.Send(new ReCertifyRequest()
        .WithUniqueIdentifier(certificate)
        .WithOffset((uint)startsIn.TotalSeconds)).UniqueIdentifier!;

// Follows the links from an old certificate to the last one.
static string Current(Client client, string certificate)
{
    // Link in KMIP 2.x, Replacement Object Link in 3.0.
    uint tag = Item.LinkTag(LinkType.ReplacementObjectLink, client.Version);
    string last = certificate;
    while (true)
    {
        Attributes read = client.GetAttributes(last).WithAttribute(tag).Send().Attributes!;
        string? next = null;
        foreach (Item attribute in read)
        {
            ItemLink? link = attribute.AsLink();
            if (link is { LinkType: LinkType.ReplacementObjectLink })
            {
                next = link.Value.LinkedObject;
            }
        }
        if (next is null)
        {
            return last;
        }
        last = next;
    }
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the certificate to renew. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `CertificateRequestUniqueIdentifier` | `Id?` | *Certificate Request Unique Identifier* of a certificate request object. |
| `CertificateRequestType` | `uint` | *Certificate Request Type*, if the request carries a certificate request. Values of `CertificateRequestType`; 0 if absent. |
| `CertificateRequestValue` | `byte[]?` | *Certificate Request Value*: the certificate request. |
| `Offset` | `uint?` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new certificate. |
| `Attributes` | `Attributes?` | *Attributes* for the new certificate. |
| `ProtectionStorageMasks` | `IReadOnlyList<uint>?` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the new certificate. |

## What can go wrong

- **The dates are those of the old one**: without an *Offset* they are copied, and the new certificate may be born expired.
- **Only once for each certificate**: the next time, the one to renew is the new one.
- **A new key needs *Certify***: this keeps the key.

## Related

[Certify](certify.md), [Validate](validate.md), [Re-key Key Pair](re-key-key-pair.md).

<!-- /generated -->
