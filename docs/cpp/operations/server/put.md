# Put, sent by the server (C++)

<!-- generated: about -->

Part of the [C++ guide](../../../cpp.md): [every operation](../../operations.md).

The server sends a key, a certificate or another object without being
asked: a new one, or one that takes the place of another (*Put
Function*). The client answers that it has it, with nothing else, or
refuses it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `PutRequest` |
| Response | `PutResponse` |

<!-- /generated -->

## Basic example

Keep an object pushed by the server, in `Handler::on_put`. Returning tells the
server it was delivered, so it is stored before:

```cpp
#include <map>

// What Put delivered, by identifier. `serve` calls the handler on its own thread.
std::map<std::string, kmipkit::Item> received;

kmipkit::Handler handler{};
handler.on_put = [&received](const kmipkit::PutRequest& req) {
    if (req.unique_identifier.kind != kmipkit::IdKind::Text) {
        throw kmipkit::Refusal(
            kmipkit::spec::ResultReason::InvalidField, "only text identifiers are accepted");
    }
    received.insert_or_assign(req.unique_identifier.text, req.object);
};
```

## Advanced example

Distinguish between new and replacement *Put* requests and refuse unexpected object types with `kmipkit::Refusal`:

```cpp
#include <map>

std::map<std::string, kmipkit::Item> received;

kmipkit::Handler handler{};
handler.on_put = [&received](const kmipkit::PutRequest& req) {
    using namespace kmipkit;
    const auto& replaced = req.replaced_unique_identifier;
    // A number has no text: two of them would be the same entry.
    if (req.unique_identifier.kind != IdKind::Text ||
        (replaced && replaced->kind != IdKind::Text)) {
        throw Refusal(spec::ResultReason::InvalidField, "only text identifiers are accepted");
    }
    if (Structures::object_type_of(req.object) != spec::ObjectType::SymmetricKey) {
        throw Refusal(spec::ResultReason::InvalidField, "only symmetric keys are accepted");
    }
    received.insert_or_assign(req.unique_identifier.text, req.object);
    if (req.put_function == spec::PutFunction::Replace && replaced
        && replaced->text != req.unique_identifier.text) {
        received.erase(replaced->text);
    }
};
```

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | **Required.** *Unique Identifier* of the object. |
| `put_function` | `spec::PutFunction` | **Required.** *Put Function*: whether the object is new or replaces another. Values of `PutFunction`. |
| `replaced_unique_identifier` | `std::optional<Id>` | *Replaced Unique Identifier* of the object this one replaces. If the client does not have that object, this one is new to it. |
| `object` | `Item` | **Required.** The object. An item whose tag is the type of the object. |
| `attributes` | `std::optional<Attributes>` | *Attributes* the server sends with the object. |

## What the client answers

No fields.

## What can go wrong

- **Answering before storing it**: the server understands that the client has the object. Store it first.
- **Replacing one that is not there**: KMIP says to take it as new.
- **It is key material from outside**: what arrives is trusted because of the certificate of who sends it. Never accept a server without one.

## Related

[Notify](../server/notify.md), [Get](../get.md), [Set Endpoint Role](../set-endpoint-role.md).

<!-- /generated -->
