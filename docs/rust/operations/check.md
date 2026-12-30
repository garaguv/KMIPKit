# Check (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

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

This asks whether a key may be used to encrypt.

```rust
use kmipkit::spec::CryptographicUsageMask;

let answer = client.check(&key).usage(CryptographicUsageMask::ENCRYPT).send()?;
match answer.cryptographic_usage_mask {
    Some(denied) => println!("{key} may not be used for {denied:?}"),
    None if answer.unique_identifier.is_some() => println!("{key} may encrypt"),
    None => println!("the server did not say"), // an answer that names no key allows nothing
}
```

A server may also refuse the request instead of answering with the denied
value. `send` then returns the error.

## Advanced example

In a batch, *Check* protects the requests after it: the key is read only if it
has at least 1000 units of its *Usage Limits* left and may encrypt. The
requests after *Locate* use the key it found, so one message does all the work.
The batch stops at the first failure, so a key that may not be used is not
returned: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0
refuse a *Check* of a use the key does not have. KMIP has another answer for
a use that is denied, a success with the values denied and no identifier,
after which the *Get* has no object to read (KMIP 2.1 §6.1.7): look at the
answer to the *Check* before using the key.

```rust
use kmipkit::protocol::Identifier;
use kmipkit::spec::{BatchErrorContinuationOption, CryptographicUsageMask};

let locate = client.locate().name("backups").maximum_items(1).into_request();
let check = client
    .check(Identifier::placeholder())
    .usage(CryptographicUsageMask::ENCRYPT)
    .with(|request| request.usage_limits_count = Some(1000))
    .into_request();
let get = client.get(Identifier::placeholder()).into_request();

let mut batch = client.batch().on_error(BatchErrorContinuationOption::Stop);
let located = batch.add(&locate)?;
let checked = batch.add(&check)?;
let got = batch.add(&get)?;
let results = batch.send()?;

results.get(&located)?;
match results.get(&checked) {
    // A value in the answer is a no, and one that names no key allows nothing.
    Ok(answer)
        if answer.unique_identifier.is_none()
            || answer.usage_limits_count.is_some()
            || answer.cryptographic_usage_mask.is_some() =>
    {
        println!("units denied: {:?}", answer.usage_limits_count);
        println!("uses denied: {:?}", answer.cryptographic_usage_mask);
    }
    Ok(_) => println!("read {}", results.get(&got)?.unique_identifier),
    Err(error) => println!("not checked: {error}"),
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the object to check. `None`, only in KMIP 2.x, means the ID Placeholder. |
| `usage_limits_count` | `Option<i64>` | *Usage Limits Count*: the amount of usage the client intends. |
| `cryptographic_usage_mask` | `Option<CryptographicUsageMask>` | *Cryptographic Usage Mask*: the uses the client intends. |
| `lease_time` | `Option<u32>` | *Lease Time* the client wants, in seconds. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the object, if the use is allowed. Absent if it is not: the other fields then say what was denied. |
| `usage_limits_count` | `Option<i64>` | *Usage Limits Count*: returned if the amount asked for is not available. |
| `cryptographic_usage_mask` | `Option<CryptographicUsageMask>` | *Cryptographic Usage Mask*: returned if the uses asked for are not all allowed. |
| `lease_time` | `Option<u32>` | *Lease Time*: returned if the lease asked for is too long. |

## What can go wrong

- **A denial may come without an error**: look at the fields of the answer. One that repeats a value of the request is saying no to it.
- **A refusal instead**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 refuse the operation (*Incompatible Cryptographic Usage Mask*) instead of answering with the values.
- **It reserves nothing**: what was allowed may not be a moment later. *Get Usage Allocation* reserves.

## Related

[Get Usage Allocation](get-usage-allocation.md), [Obtain Lease](obtain-lease.md), [Locate](locate.md), [Get](get.md).

<!-- /generated -->
