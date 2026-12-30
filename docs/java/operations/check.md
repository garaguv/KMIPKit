# Check (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The request says what the client wants to do: some uses
(*Cryptographic Usage Mask*), an amount (*Usage Limits Count*) or a time
(*Lease Time*). If it is allowed, the server answers with the object's
identifier. If not, it answers with the values that are not.

KMIP means it for a batch, between a *Locate* and a *Get*: if the check
fails, the rest has no object to work on.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.check` |
| Request | `CheckRequest` |
| Response | `CheckResponse` |

<!-- /generated -->

## Basic example

Asks whether a key may be used to encrypt. The answer repeats a value of the
request only if it is the reason to say no. A server may refuse instead, and
then the call throws a `KmipServerException` (*Incompatible Cryptographic
Usage Mask*): Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP
0.17.0 do.

```java
CheckResponse checked = client.check(new CheckRequest()
    .uniqueIdentifier(key)
    .cryptographicUsageMask(CryptographicUsageMask.ENCRYPT));
// An answer that does not name the key allows nothing.
boolean mayEncrypt = checked.uniqueIdentifier() != null && checked.cryptographicUsageMask() == null;
System.out.println(mayEncrypt ? "the key may encrypt" : "the key may not encrypt");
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

```java
static Optional<Item> getIfAllowed(Client client, String name) {
    Id found = Id.placeholder(UniqueIdentifier.ID_PLACEHOLDER);
    try (Batch batch = client.batch()) {
        batch.onError(BatchErrorContinuationOption.STOP);
        Receipt<LocateResponse> located = batch.add(client.locate().name(name).request());
        Receipt<CheckResponse> checked = batch.add(new CheckRequest()
            .uniqueIdentifier(found)
            .cryptographicUsageMask(CryptographicUsageMask.WRAP_KEY));
        Receipt<GetResponse> got = batch.add(client.get(found).request());

        BatchResults results = batch.send();
        if (results.get(located).uniqueIdentifiers().size() != 1) {
            return Optional.empty();      // none, or several: there is no placeholder
        }
        CheckResponse answer = results.get(checked);
        if (answer.uniqueIdentifier() == null || answer.cryptographicUsageMask() != null) {
            return Optional.empty();      // the key may not wrap
        }
        return Optional.of(results.get(got).object());
    }
}
```

`results.get(...)` throws the error of that request if it failed
([batches](../batches.md#each-request-has-its-own-outcome)).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object to check. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `usageLimitsCount` | `Long` | *Usage Limits Count*: the amount of usage the client intends. |
| `cryptographicUsageMask` | `Integer` | *Cryptographic Usage Mask*: the uses the client intends. |
| `leaseTime` | `Integer` | *Lease Time* the client wants, in seconds. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object, if the use is allowed. Absent if it is not: the other fields then say what was denied. |
| `usageLimitsCount` | `Long` | *Usage Limits Count*: returned if the amount asked for is not available. |
| `cryptographicUsageMask` | `Integer` | *Cryptographic Usage Mask*: returned if the uses asked for are not all allowed. |
| `leaseTime` | `Integer` | *Lease Time*: returned if the lease asked for is too long. |

## What can go wrong

- **A denial may come without an error**: look at the fields of the answer. One that repeats a value of the request is saying no to it.
- **A refusal instead**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 refuse the operation (*Incompatible Cryptographic Usage Mask*) instead of answering with the values.
- **It reserves nothing**: what was allowed may not be a moment later. *Get Usage Allocation* reserves.

## Related

[Get Usage Allocation](get-usage-allocation.md), [Obtain Lease](obtain-lease.md), [Locate](locate.md), [Get](get.md).

<!-- /generated -->
