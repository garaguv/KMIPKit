# Query Asynchronous Requests (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

With nothing in the request, all of this client's; with correlation
values or operations, those alone. Each comes with its state. It finds
again the requests of a program that was stopped. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.query_asynchronous_requests` |
| Request | `QueryAsynchronousRequestsRequest` |
| Response | `QueryAsynchronousRequestsResponse` |

<!-- /generated -->

## Basic example

This lists the requests of this client that the server performs later.

```rust
let answer = client.query_asynchronous_requests().send()?;
for request in &answer.asynchronous_requests {
    println!("{}: {}", request.operation, request.processing_stage);
}
```

## Advanced example

A program that was stopped does not have its correlation values any more. This
asks only for its *Create* requests, and waits for the ones that are not
finished.

```rust
use std::time::Duration;

use kmipkit::Error;
use kmipkit::protocol::operations::{CreateResponse, Operations};
use kmipkit::spec::{Operation, ProcessingStage};

let requests = client
    .query_asynchronous_requests()
    .with(|request| {
        request.operations = Some(Operations::default().with(|made| made.operations = vec![Operation::Create.into()]));
    })
    .send()?
    .asynchronous_requests;

for request in requests {
    if request.processing_stage != ProcessingStage::Completed {
        println!("still running, asked at {}", request.submission_date);
    }
    let value = request.asynchronous_correlation_value;
    let created: CreateResponse = loop {
        match client.poll(value.clone()).send() {
            Err(Error::Pending(_)) => std::thread::sleep(Duration::from_secs(1)),
            polled => break polled?.payload(client.version())?,
        }
    };
    println!("created {}", created.unique_identifier);
}
```

`submission_date` is in microseconds since 1970. A program that did keep its
values asks for those alone, in `asynchronous_correlation_values`.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_values` | `Option<AsynchronousCorrelationValues>` | *Asynchronous Correlation Values*: only these requests. |
| `operations` | `Option<Operations>` | *Operations*: only the requests of these operations. |

## The response

| Field | Type | What it is |
|---|---|---|
| `asynchronous_requests` | `Vec<AsynchronousRequest>` | *Asynchronous Request*, once for each request that matches. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **An empty list**: every result was collected, or the server does not keep them.

## Related

[Poll](poll.md), [Process](process.md), [Cancel](cancel.md).

<!-- /generated -->
