# Poll (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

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

Poll for the completion of an asynchronous request using its correlation value:

```cpp
kmipkit::PollRequest req{};
req.asynchronous_correlation_value = correlation_value;
// The answer is that of the operation polled, a Create here.
auto created = kmipkit::CreateResponse::from_poll(client.poll(req));
std::cout << "Created " << created.unique_identifier.text << '\n';
```

`from_poll`, which every response has (from 1.4.0 on), reads the answer as
that of the operation polled. `fields` of the `PollResponse` has the same, as items.

## Advanced example

Ask up to five times, a second apart, while the server says it is not done (`PendingError`):

```cpp
kmipkit::PollRequest req{};
req.asynchronous_correlation_value = correlation_value;

for (int attempt = 1;; ++attempt) {
    try {
        auto res = client.poll(req);
        std::cout << "Completed with " << res.fields.size() << " field(s)\n";
        break;
    } catch (const kmipkit::PendingError&) {
        if (attempt == 5) {
            throw; // still pending: the correlation value is good for later
        }
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }
}
```

The answer of *Poll* does not say in which version it was written, so it is read
in the first of KMIP 2.1, 2.0 and 3.0 that it fits. The fields of a vendor that
came with it are in the response (`extensions`). With the version of the connection,
`CreateResponse::from_poll(polled, client.version())`, from 1.5.0 on, reads it in
that version and no other, as an answer given at once.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_value` | `std::vector<std::uint8_t>` | **Required.** *Asynchronous Correlation Value* of the request polled. |

## The response

| Field | Type | What it is |
|---|---|---|
| `fields` | `std::vector<Item>` | The fields of the payload, except those with a vendor's tag. |

## What can go wrong

- **Asking without a pause**: wait between one and the next.
- **A limit looked at between requests**: one on its way can take as long as the timeout of the connection.
- **The value may be of no use twice**: once the result is given, the server may forget it.
- **The server did it at once**: one that is asked to answer later may not, and the first answer is the result.

## Related

[Cancel](cancel.md), [Process](process.md), [Query Asynchronous Requests](query-asynchronous-requests.md).

<!-- /generated -->
