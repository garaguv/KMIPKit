# Poll (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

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

Creates a key asynchronously and asks for the result until it is there.
*Operation Pending* is an exception of the kind `PENDING`, and it is not a
failure.

```java
static String createLater(Client client) throws InterruptedException {
    byte[] correlation;
    try {
        return client.createAesKey(256)
            .asynchronous(AsynchronousIndicator.OPTIONAL)
            .send().uniqueIdentifier().text();    // the server answered at once
    } catch (KmipException pending) {
        if (pending.kind() != ErrorKind.PENDING) {
            throw pending;
        }
        correlation = pending.correlationValue();
    }
    while (true) {
        Thread.sleep(1000);
        try {
            PollResponse done = client.poll(new PollRequest().asynchronousCorrelationValue(correlation));
            // The answer is that of Create.
            return CreateResponse.fromPoll(done).uniqueIdentifier().text();
        } catch (KmipException still) {
            if (still.kind() != ErrorKind.PENDING) {
                throw still;                      // the server could not do it
            }
        }
    }
}
```

`fromPoll`, which every response has (from 1.4.0 on), reads the answer as
that of the operation polled. `done.fields()` has the same, as items.

## Advanced example

Waits for a result, but not for ever. The pause grows up to a limit, so that
the server is not asked too often. When the time is over, the program
cancels the request, and takes the result if it came in the meantime.

```java
static Optional<List<Item>> waitFor(Client client, byte[] correlation, Duration atMost)
        throws InterruptedException {
    long end = System.nanoTime() + atMost.toNanos();
    long pause = 500;
    while (System.nanoTime() - end < 0) {
        Optional<List<Item>> done = ask(client, correlation);
        if (done.isPresent()) {
            return done;
        }
        Thread.sleep(pause);
        pause = Math.min(pause * 2, 10_000);
    }
    int result = client.cancel(new CancelRequest()
        .asynchronousCorrelationValue(correlation)).cancellationResult();
    return result == CancellationResult.COMPLETED ? ask(client, correlation) : Optional.empty();
}

/** The fields of the answer, or empty if the server has not finished. */
static Optional<List<Item>> ask(Client client, byte[] correlation) {
    try {
        return Optional.of(client.poll(new PollRequest()
            .asynchronousCorrelationValue(correlation)).fields());
    } catch (KmipException pending) {
        if (pending.kind() != ErrorKind.PENDING) {
            throw pending;
        }
        return Optional.empty();
    }
}
```

[Cancel](cancel.md#advanced-example) shows what each result means.

The answer of *Poll* does not say in which version it was written, so it is read
in the first of KMIP 2.1, 2.0 and 3.0 that it fits. The fields of a vendor that
came with it are in the response (`extensions`). With the version of the connection,
`CreateResponse.fromPoll(done, client.version())`, from 1.5.0 on, reads it in
that version and no other, as an answer given at once.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronousCorrelationValue` | `byte[]` | **Required.** *Asynchronous Correlation Value* of the request polled. |

## The response

| Field | Type | What it is |
|---|---|---|
| `fields` | `List<Item>` | The fields of the payload, except those with a vendor's tag. |

## What can go wrong

- **Asking without a pause**: wait between one and the next.
- **A limit looked at between requests**: one on its way can take as long as the timeout of the connection.
- **The value may be of no use twice**: once the result is given, the server may forget it.
- **The server did it at once**: one that is asked to answer later may not, and the first answer is the result.

## Related

[Cancel](cancel.md), [Process](process.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
