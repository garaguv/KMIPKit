# Activate (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

Moves an object from the state Pre-Active to Active, with its
*Activation Date* now. Only an Active key encrypts, signs or derives.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.activate` |
| Request | `ActivateRequest` |
| Response | `ActivateResponse` |

<!-- /generated -->

## Basic example

Move a newly created key from Pre-Active to Active using the shortcut:

```cpp
auto res = client.activate(key).send();
std::cout << "Activated " << res.unique_identifier.text << '\n';
```

## Advanced example

Activate a key in the same round trip as *Create* by chaining it inside a `Batch` with the ID placeholder:

```cpp
auto batch = client.batch();
kmipkit::CreateRequest create_req{};
create_req.object_type = kmipkit::spec::ObjectType::SymmetricKey;
create_req.attributes = kmipkit::Attributes{}
    .cryptographic_algorithm(kmipkit::spec::CryptographicAlgorithm::AES)
    .cryptographic_length(256);

auto r_create = batch.add_create(create_req);
auto r_activate = batch.add_activate(kmipkit::ActivateRequest{
    .unique_identifier = kmipkit::Batch::id_placeholder(),
});
auto results = batch.send();
auto id = results.get(r_create).unique_identifier;
(void)results.get(r_activate);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the object to activate. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the object. |

## What can go wrong

- **It is not Pre-Active**: an object is activated once, and KMIP allows it only in that state.
- **A pair is two objects**: the private and the public key are activated each on its own.

## Related

[Create](create.md), [Encrypt](encrypt.md), [Revoke](revoke.md), [Destroy](destroy.md).

<!-- /generated -->
