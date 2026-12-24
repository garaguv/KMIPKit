# Query Asynchronous Requests (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

With nothing in the request, all of this client's; with correlation
values or operations, those alone. Each comes with its state. It finds
again the requests of a program that was stopped. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `client.queryAsynchronousRequests` |
| Request | `QueryAsynchronousRequestsRequest` |
| Response | `QueryAsynchronousRequestsResponse` |

<!-- /generated -->

## Basic example

Lists the requests that are not finished, or whose result nobody has asked
for.

```java
List<Item> requests = client.queryAsynchronousRequests(
    new QueryAsynchronousRequestsRequest()).asynchronousRequests();
for (Item request : requests == null ? List.<Item>of() : requests) {
    System.out.println(Kmip.valueName(Tag.OPERATION, request.child(Tag.OPERATION).enumerationValue())
        + ": " + Kmip.valueName(Tag.PROCESSING_STAGE, request.child(Tag.PROCESSING_STAGE).enumerationValue()));
}
```

## Advanced example

A program that starts again finds the creations it was waiting for. The
request asks for *Create* only, and the answer has for each one its
correlation value, which is what [Poll](poll.md) needs, and its stage. The
ones that are finished go to `ready`, to be polled now; the method returns
the others.

```java
static List<byte[]> creations(Client client, List<byte[]> ready) {
    List<Item> requests = client.queryAsynchronousRequests(new QueryAsynchronousRequestsRequest()
        .operations(Item.structure(Tag.OPERATIONS,
            Item.enumeration(Tag.OPERATION, Operation.CREATE)))).asynchronousRequests();
    List<byte[]> running = new ArrayList<>();
    for (Item request : requests == null ? List.<Item>of() : requests) {
        byte[] correlation = request.child(Tag.ASYNCHRONOUS_CORRELATION_VALUE).bytesValue();
        if (request.child(Tag.PROCESSING_STAGE).enumerationValue() == ProcessingStage.COMPLETED) {
            ready.add(correlation);               // poll it: the key is made
        } else {
            running.add(correlation);
        }
    }
    return running;
}

/** Whether the server still knows a request whose correlation value was stored. */
static boolean stillKnown(Client client, byte[] correlation) {
    List<Item> requests = client.queryAsynchronousRequests(new QueryAsynchronousRequestsRequest()
        .asynchronousCorrelationValues(Item.structure(Tag.ASYNCHRONOUS_CORRELATION_VALUES,
            Item.bytes(Tag.ASYNCHRONOUS_CORRELATION_VALUE, correlation)))).asynchronousRequests();
    return requests != null && !requests.isEmpty();
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronousCorrelationValues` | `Item` | *Asynchronous Correlation Values*: only these requests. An item with tag `Tag.ASYNCHRONOUS_CORRELATION_VALUES`. |
| `operations` | `Item` | *Operations*: only the requests of these operations. An item with tag `Tag.OPERATIONS`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `asynchronousRequests` | `List<Item>` | *Asynchronous Request*, once for each request that matches. Items with tag `Tag.ASYNCHRONOUS_REQUEST`. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **An empty list**: every result was collected, or the server does not keep them.

## Related

[Poll](poll.md), [Process](process.md), [Cancel](cancel.md).

<!-- /generated -->
