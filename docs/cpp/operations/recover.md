# Recover (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

Once the server answers, the object is at hand again and can be read and
used as before. It may take long if the archive is slow: a server may
answer later, to a request sent asynchronously.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.recover` |
| Request | `RecoverRequest` |
| Response | `RecoverResponse` |

<!-- /generated -->

## Basic example

Bring an archived object back to on-line storage:

```cpp
kmipkit::RecoverRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
auto res = client.recover(req);
```

## Advanced example

Recover an archived object asynchronously and poll if the restore is deferred:

```cpp
kmipkit::RecoverRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
kmipkit::CallOptions call{};
call.asynchronous = kmipkit::spec::AsynchronousIndicator::Optional;

try {
    (void)client.send(req, call);
} catch (const kmipkit::PendingError& pending) {
    kmipkit::PollRequest poll{};
    poll.asynchronous_correlation_value = pending.correlation_value();
    (void)client.poll(poll);
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the object to recover. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **It takes longer than the client waits**: raise the limit of this exchange and the timeout of the connection, which bounds each read, or send it asynchronously and *Poll*.

## Related

[Archive](archive.md), [Get](get.md), [Poll](poll.md).

<!-- /generated -->
