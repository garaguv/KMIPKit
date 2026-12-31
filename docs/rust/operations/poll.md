# Poll (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

A request sent with an *Asynchronous Indicator* may be answered with an
*Asynchronous Correlation Value* instead of a result. *Poll* asks for
that result: it is pending, or it is the answer the request would have
had.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.poll` |
| Request | `PollRequest` |
| Response | `PollResponse` |

<!-- /generated -->

## Basic example

This lets the server create a key later, and asks every second until it is
done.

```rust
use std::time::Duration;

use kmipkit::Error;
use kmipkit::protocol::operations::{CreateResponse, KeyPurpose};
use kmipkit::spec::AsynchronousIndicator;

let asked = client
    .create_aes_key(256, KeyPurpose::Encrypt)?
    .asynchronous(AsynchronousIndicator::Optional)
    .send();
let created: CreateResponse = match asked {
    Err(Error::Pending(correlation_value)) => loop {
        std::thread::sleep(Duration::from_secs(1));
        match client.poll(correlation_value.clone()).send() {
            Err(Error::Pending(_)) => continue,
            // The answer is that of the operation that was asked for.
            polled => break polled?.response(client.version())?,
        }
    },
    answered => answered?,    // the server did it at once
};
println!("created {}", created.unique_identifier);
```

## Advanced example

This waits for an RSA pair at most one minute, with longer and longer pauses,
and then cancels the request. Use it when a slow server must not stop the
program.

```rust
use std::time::{Duration, Instant};

use kmipkit::Error;
use kmipkit::protocol::operations::{CreateKeyPairResponse, KeyPurpose};
use kmipkit::spec::{AsynchronousIndicator, CryptographicAlgorithm};

let asked = client
    .create_key_pair(CryptographicAlgorithm::Rsa, 4096, KeyPurpose::Sign)?
    .asynchronous(AsynchronousIndicator::Mandatory)
    .send();
let correlation_value = match asked {
    Err(Error::Pending(value)) => value,
    Err(error) => return Err(error.into()),
    Ok(_) => return Err("the server answered at once".into()),
};

let deadline = Instant::now() + Duration::from_secs(60);
let mut pause = Duration::from_millis(250);
let pair: CreateKeyPairResponse = loop {
    std::thread::sleep(pause);
    match client.poll(correlation_value.clone()).send() {
        Err(Error::Pending(_)) if Instant::now() >= deadline => {
            let answer = client.cancel(correlation_value).send()?;
            return Err(format!("too slow; cancel: {}", answer.cancellation_result).into());
        }
        Err(Error::Pending(_)) => pause = (pause * 2).min(Duration::from_secs(5)),
        polled => break polled?.response(client.version())?,
    }
};
println!("private key {}", pair.private_key_unique_identifier);
```

The pair may exist even after the cancel, if it was too late:
[Cancel](cancel.md#advanced-example) shows what to do.

`response(version)` (from 1.5.0 on) reads the answer in the version it is given,
that of the connection, with all that came with it: the fields of a vendor, the
message as it arrived and the attributes that were not read. `payload(version)`
reads only the fields of the operation; the rest stays in the `PollResponse`.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `Vec<u8>` | **Required.** *Asynchronous Correlation Value* of the request polled. |

## The response

| Field | Type | What it is |
|---|---|---|
| `fields` | `Vec<Ttlv>` | The fields of the payload, except those with a vendor's tag. |

## What can go wrong

- **Asking without a pause**: wait between one and the next.
- **A limit looked at between requests**: one on its way can take as long as the timeout of the connection.
- **The value may be of no use twice**: once the result is given, the server may forget it.
- **The server did it at once**: one that is asked to answer later may not, and the first answer is the result.

## Related

[Cancel](cancel.md), [Process](process.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
