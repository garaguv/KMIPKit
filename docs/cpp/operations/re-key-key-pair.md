# Re-key Key Pair (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

As *Re-key*, for a pair: the request names the private key, and the
answer has the identifiers of the two new keys. Names pass to the new
pair, and links join each key with the one that replaces it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.re_key_key_pair` |
| Request | `ReKeyKeyPairRequest` |
| Response | `ReKeyKeyPairResponse` |

<!-- /generated -->

## Basic example

Rotate an asymmetric key pair using the shortcut:

```cpp
auto pair = client.re_key_key_pair(private_key).send();
std::cout << "New private key: " << pair.private_key_unique_identifier.text << '\n';
```

## Advanced example

Rotate an asymmetric key pair with a delayed activation offset and one more name for each key.
The new keys take the names of the old ones, which are left without them (KMIP 2.1 §6.1.47):

```cpp
kmipkit::ReKeyKeyPairRequest req{};
req.private_key_unique_identifier = kmipkit::Id::of(private_key);
req.offset = 86400;
req.private_key_attributes = kmipkit::Attributes{}.name("signing-priv-v2");
req.public_key_attributes = kmipkit::Attributes{}.name("signing-pub-v2");
auto pair = client.re_key_key_pair(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `private_key_unique_identifier` | `std::optional<Id>` | The identifier of the private key of the pair to replace. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `offset` | `std::optional<std::uint32_t>` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new key pair. |
| `common_attributes` | `std::optional<Attributes>` | *Common Attributes*: for both keys. |
| `private_key_attributes` | `std::optional<Attributes>` | *Private Key Attributes*. |
| `public_key_attributes` | `std::optional<Attributes>` | *Public Key Attributes*. |
| `common_protection_storage_masks` | `std::optional<std::vector<spec::ProtectionStorageMask>>` | *Common Protection Storage Masks*: acceptable storage protections for both keys. |
| `private_protection_storage_masks` | `std::optional<std::vector<spec::ProtectionStorageMask>>` | *Private Protection Storage Masks*. |
| `public_protection_storage_masks` | `std::optional<std::vector<spec::ProtectionStorageMask>>` | *Public Protection Storage Masks*. |

## The response

| Field | Type | What it is |
|---|---|---|
| `private_key_unique_identifier` | `Id` | *Private Key Unique Identifier* of the new private key. |
| `public_key_unique_identifier` | `Id` | *Public Key Unique Identifier* of the new public key. |

## What can go wrong

- **The certificate is of the old public key**: the new pair needs one of its own (*Certify*).
- **The old public key is still needed** to verify what the old private key signed.
- **The request names the private key**, not the public one.

## Related

[Create Key Pair](create-key-pair.md), [Certify](certify.md), [Re-key](re-key.md), [Re-certify](re-certify.md).

<!-- /generated -->
