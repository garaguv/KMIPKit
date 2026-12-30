# Check (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

The request says what the client wants to do: some uses
(*Cryptographic Usage Mask*), an amount (*Usage Limits Count*) or a time
(*Lease Time*). If it is allowed, the server answers with the object's
identifier. If not, it answers with the values that are not.

KMIP means it for a batch, between a *Locate* and a *Get*: if the check
fails, the rest has no object to work on.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Check` |
| Request | `CheckRequest` |
| Response | `CheckResponse` |

<!-- /generated -->

## Basic example

Asks whether a key may be used to encrypt. The answer repeats a value of the
request only if it is the reason to say no. A server may refuse instead, and
then the call throws a `KmipServerException` (*Incompatible Cryptographic
Usage Mask*): Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP
0.17.0 do.

```csharp
CheckResponse checkedResult = client.Check(new CheckRequest()
    .WithUniqueIdentifier(key)
    .WithCryptographicUsageMask(CryptographicUsageMask.Encrypt));
// An answer that does not name the key allows nothing.
bool mayEncrypt = checkedResult.UniqueIdentifier is not null && checkedResult.CryptographicUsageMask is null;
Console.WriteLine(mayEncrypt ? "the key may encrypt" : "the key may not encrypt");
```

## Advanced example

Finds a key by its name, checks that it may wrap, and reads it, all in one
message. Each request acts on the object of the one before, the *ID
Placeholder*. The batch stops at the first failure, so a key that may not
be used is not returned:
Eviden KMS 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0
refuse the *Check*. KMIP has another answer for a use that is denied, a
success with the values denied and no identifier, after which the *Get* has
no object to read: look at the answer to the *Check* before using the key.

```csharp
static Item? GetIfAllowed(Client client, string name)
{
    Id found = Id.Placeholder(UniqueIdentifier.IdPlaceholder);
    using Batch batch = client.Batch();
    batch.WithOnError(BatchErrorContinuationOption.Stop);
    Receipt<LocateResponse> located = batch.Add(client.Locate().WithName(name).Request);
    Receipt<CheckResponse> checkedResult = batch.Add(new CheckRequest()
        .WithUniqueIdentifier(found)
        .WithCryptographicUsageMask(CryptographicUsageMask.WrapKey));
    Receipt<GetResponse> got = batch.Add(client.Get(found).Request);

    BatchResults results = batch.Send();
    if (results.Get(located).UniqueIdentifiers is not { Count: 1 })
    {
        return null;                      // none, or several: there is no placeholder
    }
    CheckResponse answer = results.Get(checkedResult);
    if (answer.UniqueIdentifier is null || answer.CryptographicUsageMask is not null)
    {
        return null;                      // the key may not wrap
    }
    return results.Get(got).Object;
}
```

`results.Get(...)` throws the error of that request if it failed
([batches](../batches.md#each-request-has-its-own-outcome)).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object to check. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `UsageLimitsCount` | `long?` | *Usage Limits Count*: the amount of usage the client intends. |
| `CryptographicUsageMask` | `uint?` | *Cryptographic Usage Mask*: the uses the client intends. |
| `LeaseTime` | `uint?` | *Lease Time* the client wants, in seconds. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the object, if the use is allowed. Absent if it is not: the other fields then say what was denied. |
| `UsageLimitsCount` | `long?` | *Usage Limits Count*: returned if the amount asked for is not available. |
| `CryptographicUsageMask` | `uint?` | *Cryptographic Usage Mask*: returned if the uses asked for are not all allowed. |
| `LeaseTime` | `uint?` | *Lease Time*: returned if the lease asked for is too long. |

## What can go wrong

- **A denial may come without an error**: look at the fields of the answer. One that repeats a value of the request is saying no to it.
- **A refusal instead**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 refuse the operation (*Incompatible Cryptographic Usage Mask*) instead of answering with the values.
- **It reserves nothing**: what was allowed may not be a moment later. *Get Usage Allocation* reserves.

## Related

[Get Usage Allocation](get-usage-allocation.md), [Obtain Lease](obtain-lease.md), [Locate](locate.md), [Get](get.md).

<!-- /generated -->
