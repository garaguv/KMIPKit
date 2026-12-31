# Cancel (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

The answer has a *Cancellation Result*: *Canceled*, *Unable to Cancel*,
*Completed* (it was already done), *Failed* or *Unavailable* (the server
knows no such request).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.cancel` |
| Request | `CancelRequest` |
| Response | `CancelResponse` |

<!-- /generated -->

## Basic example

Asks the server to stop a request it has not finished. `correlation` is the
*Asynchronous Correlation Value* the program got with the `PENDING`
exception.

```java
static boolean cancel(Client client, byte[] correlation) {
    CancelResponse answer = client.send(new CancelRequest()
        .asynchronousCorrelationValue(correlation));
    System.out.println(Kmip.valueName(Tag.CANCELLATION_RESULT, answer.cancellationResult()));
    return answer.cancellationResult() == CancellationResult.CANCELED;
}
```

## Advanced example

Cancels the creation of a key and leaves nothing behind. If the server had
already made the key, the program looks for it by the name it gave it and
destroys it.

```java
static void cancelCreate(Client client, byte[] correlation, String name) {
    int result = client.send(new CancelRequest()
        .asynchronousCorrelationValue(correlation)).cancellationResult();
    switch (result) {
        case CancellationResult.CANCELED -> System.out.println("canceled: there is no key");
        case CancellationResult.FAILED -> System.out.println("it had failed: there is no key");
        case CancellationResult.COMPLETED -> destroyByName(client, name);
        case CancellationResult.UNABLE_TO_CANCEL ->
            System.out.println("it goes on: poll until it ends, then destroy the key");
        default -> {                              // Unavailable: the server does not know the request
            System.out.println("no such request: look for the key");
            destroyByName(client, name);
        }
    }
}

static void destroyByName(Client client, String name) {
    Item reason = Structures.revocationReason(
        RevocationReasonCode.CESSATION_OF_OPERATION, "its creation was canceled");
    for (Id id : client.locate().name(name).send().uniqueIdentifiers()) {
        client.retire(id.text(), reason).send();
        System.out.println("destroyed " + id.text());
    }
}
```

This needs a name that no other key has.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronousCorrelationValue` | `byte[]` | **Required.** *Asynchronous Correlation Value* of the request to cancel. |

## The response

| Field | Type | What it is |
|---|---|---|
| `asynchronousCorrelationValue` | `byte[]` | *Asynchronous Correlation Value* of the request. |
| `cancellationResult` | `int` | *Cancellation Result*: whether it was cancelled. Values of `CancellationResult`. |

## What can go wrong

- **Looking only at whether the call failed**: the answer may be that it was not canceled.
- **What was half done**: after a cancel that did not arrive in time, the object may exist. Look for it.

## Related

[Poll](poll.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
