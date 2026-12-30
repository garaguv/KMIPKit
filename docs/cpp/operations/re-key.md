# Re-key (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The server makes a new key with the attributes of the old one, its
*Name* included, and links each to the other. What looks the key up by
name finds the new one from then on.

The old key is not destroyed: it is what decrypts the data it encrypted.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.re_key` |
| Request | `ReKeyRequest` |
| Response | `ReKeyResponse` |

<!-- /generated -->

## Basic example

Rotate a symmetric key using the shortcut:

```cpp
auto rotated = client.re_key(key).send();
std::cout << "New key: " << rotated.unique_identifier.text << '\n';
```

## Advanced example

Rotate a symmetric key with a 1-hour activation offset and one more name using `ReKeyRequest`.
The new key takes the names of the old one, which is left without them (KMIP 2.1 §6.1.46):

```cpp
kmipkit::ReKeyRequest req{};
req.unique_identifier = kmipkit::Id::of(key);
req.offset = 3600;
req.attributes = kmipkit::Attributes{}.name("backups-v2");
auto rotated = client.re_key(req);
```

Some servers leave the old key Deactivated after the Re-key, also with an
*Offset* (Eviden KMS 5.30.0, formerly Cosmian KMS, does): with them no key is Active until the
*Offset* passes.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `std::optional<Id>` | *Unique Identifier* of the key to replace. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `offset` | `std::optional<std::uint32_t>` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new key. |
| `attributes` | `std::optional<Attributes>` | *Attributes* for the new key that differ from the old one. |
| `protection_storage_masks` | `std::optional<std::vector<spec::ProtectionStorageMask>>` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the new key. |

## What can go wrong

- **Old data is still under the old key**: keep it until that data is encrypted again. *Re-key* does not do it.
- **The new key may not be Active**: its dates are those of the old key moved by the *Offset*. Look at its *State* before using it.
- **Only once for each key**: the next time, the one to replace is the new key.

## Related

[Re-key Key Pair](re-key-key-pair.md), [Activate](activate.md), [Revoke](revoke.md), [Locate](locate.md).

<!-- /generated -->
