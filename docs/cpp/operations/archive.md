# Archive (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The client says that, for its part, the object need not be at hand. When
it is moved, and where, is the server's decision. An archived object
is brought back with *Recover* before it is used.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.archive` |
| Request | `ArchiveRequest` |
| Response | `ArchiveResponse` |

<!-- /generated -->

## Basic example

Tell the server that it may archive an object. When, and where to, the server decides:

```cpp
kmipkit::ArchiveRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
auto res = client.archive(req);
```

## Advanced example

Archive an object asynchronously and inspect whether the server queued it:

```cpp
kmipkit::ArchiveRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
kmipkit::CallOptions call{};
call.asynchronous = kmipkit::spec::AsynchronousIndicator::Optional;

try {
    auto res = client.send(req, call);
    std::cout << "Archived immediately: " << res.unique_identifier.text << '\n';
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
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the object to archive. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **Nothing seems to change**: the server may archive it later, or never.
- **Later operations fail**: an archived object is not found by *Locate*, unless asked for, nor returned by *Get*.
- **Not every server has it**: Eviden KMS (formerly Cosmian KMS) 5.30.0 does not. *Query* lists the operations of a server.

## Related

[Recover](recover.md), [Locate](locate.md), [Destroy](destroy.md).

<!-- /generated -->
