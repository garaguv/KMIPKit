# Notify, sent by the server (C++)

<!-- generated: about -->

Part of the [C++ guide](../../../cpp.md): [every operation](../../operations.md).

For a client that keeps a copy of what the server has: the notification
has the identifier of the object, the attributes that changed, with
their new values, and those that were deleted.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `NotifyRequest` |
| Response | `NotifyResponse` |

<!-- /generated -->

## Basic example

Handle attribute change notifications pushed by the server via `Handler::on_notify`:

```cpp
kmipkit::Handler handler{};
handler.on_notify = [](const kmipkit::NotifyRequest& req) {
    std::cout << "Notify for " << req.unique_identifier.text << '\n';
};
```

## Advanced example

Inspect updated and deleted attributes inside `on_notify` and serve a TLS `Listener` connection:

```cpp
kmipkit::Handler handler{};
handler.on_notify = [](const kmipkit::NotifyRequest& req) {
    if (req.attributes) {
        if (auto state = req.attributes->state()) {
            std::cout << "New state: " << kmipkit::spec::to_string(*state) << '\n';
        }
    }
    std::cout << "Deleted attributes: " << req.deleted_attributes.size() << '\n';
};

auto conn = listener.accept();
(void)conn.serve(handler);
```

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | **Required.** *Unique Identifier* of the object. |
| `attributes` | `std::optional<Attributes>` | *Attributes* that changed, with their new values; the *Last Change Date* is among them. |
| `deleted_attributes` | `std::vector<Item>` | *Attribute Reference*, once for each attribute that was deleted. Items with tag `Tag::AttributeReference`. |

## What the client answers

No fields.

## What can go wrong

- **It does not bring the object**: if the key changed, read it with *Get*.
- **One may be lost** while the client is not listening: do not count on having seen them all.

## Related

[Put](../server/put.md), [Get Attributes](../get-attributes.md), [Set Endpoint Role](../set-endpoint-role.md).

<!-- /generated -->
