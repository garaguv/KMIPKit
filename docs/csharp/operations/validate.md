# Validate (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The request has certificates, or identifiers of those the server holds,
and perhaps a date. The answer has a *Validity Indicator*: valid,
invalid or unknown.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Validate` |
| Request | `ValidateRequest` |
| Response | `ValidateResponse` |

<!-- /generated -->

## Basic example

Checks a certificate the server has, with its chain.

```csharp
uint validity = client.Validate(new ValidateRequest()
    .WithUniqueIdentifiers([Id.Of(certificate)])).ValidityIndicator;
if (validity != ValidityIndicator.Valid)
{
    Console.WriteLine($"do not trust it: {Kmip.ValueName(Tag.ValidityIndicator, validity)}");
}
```

A bad certificate is not an exception: always read the *Validity
Indicator*.

## Advanced example

Checks a chain that came from outside, for example with a signed document.
What matters is whether it was valid the day of the signature, not today.
The certificates go in the request; the server does not store them.

```csharp
static bool WasValid(Client client, IReadOnlyList<byte[]> chain, DateTimeOffset signedAt)
{
    var certificates = chain
        .Select(der => Structures.Certificate(CertificateType.X509, der))
        .ToList();
    uint validity = client.Validate(new ValidateRequest()
        .WithCertificates(certificates)
        .WithValidityDate(signedAt.ToUnixTimeSeconds())).ValidityIndicator;
    if (validity == ValidityIndicator.Unknown)
    {
        // The server has no way to say: a missing authority, for example.
        Console.Error.WriteLine("the chain could not be checked");
    }
    return validity == ValidityIndicator.Valid;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `Certificates` | `IReadOnlyList<Item>?` | *Certificate*: certificates of the chain, given by value. Items with tag `Tag.Certificate`. |
| `UniqueIdentifiers` | `IReadOnlyList<Id>?` | *Unique Identifier* of certificates of the chain the server holds. |
| `ValidityDate` | `long?` | *Validity Date*: the instant the chain must be valid at (now, if absent), in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ValidityIndicator` | `uint` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`. |

## What can go wrong

- **Looking only at whether the call failed**: a chain that is not valid is a successful answer that says *Invalid*.
- **The chain is incomplete**: the server answers *Invalid* or *Unknown* if it does not have the authority.

## Related

[Certify](certify.md), [Signature Verify](signature-verify.md).

<!-- /generated -->
