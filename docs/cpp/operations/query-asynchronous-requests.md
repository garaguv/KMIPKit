# Query Asynchronous Requests (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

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

List all pending or uncollected asynchronous requests on a KMIP 2.1+ server:

```cpp
kmipkit::QueryAsynchronousRequestsRequest req{};
auto res = client.query_asynchronous_requests(req);
std::cout << "Pending requests: " << res.asynchronous_requests.size() << '\n';
```

## Advanced example

Filter pending asynchronous requests by a specific correlation value:

```cpp
kmipkit::QueryAsynchronousRequestsRequest req{};
req.asynchronous_correlation_values = kmipkit::Item::structure(
    kmipkit::Tag::AsynchronousCorrelationValues,
    {kmipkit::Item::bytes(kmipkit::Tag::AsynchronousCorrelationValue, correlation_value)});
auto res = client.query_asynchronous_requests(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `asynchronous_correlation_values` | `std::optional<Item>` | *Asynchronous Correlation Values*: only these requests. An item with tag `Tag::AsynchronousCorrelationValues`. |
| `operations` | `std::optional<Item>` | *Operations*: only the requests of these operations. An item with tag `Tag::Operations`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `asynchronous_requests` | `std::vector<Item>` | *Asynchronous Request*, once for each request that matches. Items with tag `Tag::AsynchronousRequest`. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **An empty list**: every result was collected, or the server does not keep them.

## Related

[Poll](poll.md), [Process](process.md), [Cancel](cancel.md).

<!-- /generated -->
