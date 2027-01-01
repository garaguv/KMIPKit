# Process (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The next *Poll* of that request will have its result, and not be
pending. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.process` |
| Request | `ProcessRequest` |
| Response | `ProcessResponse` |

<!-- /generated -->

## Basic example

Asks the server to finish a request now, and then asks for the result. After
*Process*, the server does not answer *Operation Pending* to the next
*Poll*.

```java
static List<Item> finishNow(Client client, byte[] correlation) {
    client.send(new ProcessRequest().asynchronousCorrelationValue(correlation));
    return client.send(new PollRequest().asynchronousCorrelationValue(correlation)).fields();
}
```

The fields are those of the answer to the request that was pending.

## Advanced example

Finishes all that is pending before the program stops, so that nothing is
left without its result. The server says what is pending with [Query
Asynchronous Requests](query-asynchronous-requests.md).

```java
static void finishEverything(Client client) {
    List<Item> pending = client.send(
        new QueryAsynchronousRequestsRequest()).asynchronousRequests();
    if (pending == null) {
        return;
    }
    for (Item request : pending) {
        byte[] correlation = request.child(Tag.ASYNCHRONOUS_CORRELATION_VALUE).bytesValue();
        String operation = Kmip.valueName(Tag.OPERATION, request.child(Tag.OPERATION).enumerationValue());
        try {
            client.send(new ProcessRequest().asynchronousCorrelationValue(correlation));
            List<Item> fields = client.send(new PollRequest()
                .asynchronousCorrelationValue(correlation)).fields();
            System.out.println(operation + ": done");
            for (Item field : fields) {
                if (field.tag() == Tag.UNIQUE_IDENTIFIER) {
                    System.out.println("  " + field.textValue());
                }
            }
        } catch (KmipServerException failed) {
            System.out.println(operation + ": " + failed.getMessage());   // and go on with the others
        }
    }
}
```

The list may have requests of other programs that use the same identity.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronousCorrelationValue` | `byte[]` | **Required.** *Asynchronous Correlation Value* of the request to process. |

## The response

| Field | Type | What it is |
|---|---|---|
| `asynchronousCorrelationValue` | `byte[]` | *Asynchronous Correlation Value* of the request. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **It does not return the result**: *Poll* does.
- **The requests before it in the same batch** may have to be done first.

## Related

[Poll](poll.md), [Cancel](cancel.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
