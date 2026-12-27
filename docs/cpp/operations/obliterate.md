# Obliterate (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

Where *Destroy* leaves the attributes as a record, this removes them
too: the server then answers *Object Not Found* to that identifier, and
another object may use it. It is new in KMIP 3.0.

> [!WARNING]
> **It cannot be undone, and leaves no record** of the object: what only that
> key could decrypt is lost.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.obliterate` |
| Request | `ObliterateRequest` |
| Response | `ObliterateResponse` |

<!-- /generated -->

## Basic example

Permanently remove a destroyed object and all of its metadata on a KMIP 3.0 server:

```cpp
kmipkit::ObliterateRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
auto res = client.obliterate(req);
```

## Advanced example

Destroy a key and then obliterate its record. On a connection whose KMIP version has no *Obliterate* (2.0 and 2.1) nothing is sent, and the destroyed object stays:

```cpp
(void)client.destroy(key).send();
try {
    kmipkit::ObliterateRequest req{};
    req.unique_identifier = kmipkit::Id::of(key);
    (void)client.obliterate(req);
} catch (const kmipkit::InvalidRequestError& err) {
    if (!err.is_not_in_version()) {
        throw;
    }
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | **Required.** *Unique Identifier* of the object to obliterate. |

## The response

No fields.

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: KMIP asks for a special permission, and Utimaco ESKM 8.54.9 denies the operation.

## Related

[Destroy](destroy.md), [Deactivate](deactivate.md).

<!-- /generated -->
