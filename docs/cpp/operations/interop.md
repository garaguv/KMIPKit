# Interop (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

For the interoperability tests of OASIS: the client says that a test
case begins or has ended, and *Reset* takes the server back to the state
it had when the tests began. A server in production must not have it.

> [!WARNING]
> ***Reset* may empty the server**: never send it to one with keys that matter.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.interop` |
| Request | `InteropRequest` |
| Response | `InteropResponse` |

<!-- /generated -->

## Basic example

Mark the start and end of an interoperability test case on a server under test:

```cpp
kmipkit::InteropRequest begin_req{};
begin_req.interop_function = kmipkit::spec::InteropFunction::Begin;
begin_req.interop_identifier = "TC-AES-256-GCM";
(void)client.interop(begin_req);

kmipkit::InteropRequest end_req{};
end_req.interop_function = kmipkit::spec::InteropFunction::End;
end_req.interop_identifier = "TC-AES-256-GCM";
(void)client.interop(end_req);
```

## Advanced example

Reset server test state between independent interoperability scenarios:

```cpp
kmipkit::InteropRequest reset{};
reset.interop_function = kmipkit::spec::InteropFunction::Reset;
reset.interop_identifier = "suite-2.1";
(void)client.interop(reset);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `interop_function` | `spec::InteropFunction` | **Required.** *Interop Function*: begin, end or reset. Values of `InteropFunction`. |
| `interop_identifier` | `std::string` | **Required.** *Interop Identifier*: the name of the test case. |

## The response

No fields.

## What can go wrong

- **The server refuses it**: that is how it should be outside a test.

## Related

[Query](query.md), [Log](log.md).

<!-- /generated -->
