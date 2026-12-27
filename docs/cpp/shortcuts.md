# Shortcuts

Part of the [C++ guide](../cpp.md). See also [the shortcuts, language by
language](../shortcuts.md).

The 22 operations used most often have fluent builder methods directly on
`kmipkit::Client` and `kmipkit::AsyncPool`: 24 shortcuts, since *Create* has
three. Each builder fills the underlying
request struct, lets you refine fields with chained methods, and sends the
request with `.send()` (returning `Response` on `Client` or
`std::future<Response>` on `AsyncPool`). Before sending, inspect or check any
shortcut with `.validate()`, `.preview()`, and `.request()`. The identifier may be a text
or an `Id`, such as `Batch::id_placeholder()`.

A shortcut that is kept is sent where its client was open when it was made,
also if the client has moved since; if that was closed or destroyed, it throws
`LibraryError` and sends nothing.

```cpp
auto key = client.create_aes_key(256)
    .name("billing")
    .usage(kmipkit::spec::CryptographicUsageMask::Encrypt
         | kmipkit::spec::CryptographicUsageMask::Decrypt)
    .send()
    .unique_identifier;

client.activate(key).send();
kmipkit::CryptographicParameters gcm{};
gcm.block_cipher_mode = kmipkit::spec::BlockCipherMode::GCM;
gcm.tag_length = 16; // in bytes: GCM needs it
gcm.random_iv = true; // the server makes the IV
auto enc = client.encrypt(key, data).cryptographic_parameters(gcm).send();
```

## The 24 shortcuts

| Shortcut | Operation | Example |
|---|---|---|
| `create(object_type)` | Create | `client.create(spec::ObjectType::SymmetricKey).send()` |
| `create_symmetric_key(alg, bits)` | Create | `client.create_symmetric_key(spec::CryptographicAlgorithm::AES, 256).send()` |
| `create_aes_key(bits)` | Create | `client.create_aes_key(256).name("k").send()` |
| `create_key_pair(alg, bits)` | Create Key Pair | `client.create_key_pair(spec::CryptographicAlgorithm::RSA, 2048).send()` |
| `register_object(object)` | Register | `client.register_object(std::move(obj)).name("imported").send()` |
| `locate()` | Locate | `client.locate().name("billing").maximum_items(10).send()` |
| `get(id)` | Get | `client.get(key).send()` |
| `get_attributes(id)` | Get Attributes | `client.get_attributes(key).send()` |
| `activate(id)` | Activate | `client.activate(key).send()` |
| `revoke(id, reason)` | Revoke | `client.revoke(key, reason).send()` |
| `destroy(id)` | Destroy | `client.destroy(key).send()` |
| `add_attribute(id, attr)` | Add Attribute | `client.add_attribute(key, attr).send()` |
| `set_attribute(id, attr)` | Set Attribute | `client.set_attribute(key, attr).send()` |
| `modify_attribute(id, attr)` | Modify Attribute | `client.modify_attribute(key, attr).send()` |
| `delete_attribute(id, tag)` | Delete Attribute | `client.delete_attribute(key, spec::Tag::Comment).send()`; for a vendor's attribute, a [reference](vendors.md#vendor-attributes-by-vendor-and-name) instead of the tag |
| `re_key(id)` | Re-key | `client.re_key(key).send()` |
| `re_key_key_pair(priv_id)` | Re-key Key Pair | `client.re_key_key_pair(priv).send()` |
| `certify(id)` | Certify | `client.certify(pub).certificate_request_type(type).certificate_request(csr).send()` |
| `encrypt(id, data)` | Encrypt | `client.encrypt(key, plain).cryptographic_parameters(gcm).send()` |
| `decrypt(id, data)` | Decrypt | `client.decrypt(key, ct).cryptographic_parameters(gcm).iv(iv).authenticated_encryption_tag(tag).send()` |
| `sign(id, data)` | Sign | `client.sign(priv, msg).cryptographic_parameters(sig_params).send()` |
| `signature_verify(id, data, sig)` | Signature Verify | `client.signature_verify(pub, msg, sig).cryptographic_parameters(sig_params).send()` |
| `mac(id, data)` | MAC | `client.mac(key, msg).send()` |
| `mac_verify(id, data, mac)` | MAC Verify | `client.mac_verify(key, msg, tag).send()` |

Every builder also takes what is said for one call: `.call(CallOptions)`,
`.settings(Settings)`, one method for each setting (`.mask_names(...)`,
`.json_numbers(...)`, `.text_reading(...)`...), `.values_as_given()`,
`.extension(item)`, `.asynchronous(indicator)`, `.exchange_timeout(...)` and
`.client_correlation_value(...)`, `.header_fields(...)`.

Each builder has methods for the fields of its own request:

| Builder of | Its methods |
|---|---|
| *Create* | `name`, `usage`, `object_group`, `attribute(item)`, `attributes(list)`, `protection_storage_masks` |
| *Create Key Pair* | `name(private, public)`, `curve`, `usage(private, public)`, `common_attribute(item)` (or `attribute`), `private_attribute(item)`, `public_attribute(item)` |
| *Register* | `object_type`, `name`, `usage`, `attribute(item)`, `attributes(list)` |
| *Locate* | `name`, `object_type`, `state`, `cryptographic_algorithm`, `object_group`, `attribute(item)`, `maximum_items`, `offset_items`, `storage_status_mask` |
| *Get* | `key_format_type`, `key_wrap_type`, `key_compression_type`, `key_wrapping_specification` |
| *Get Attributes* | `attribute(tag)`, `attribute(reference)`, `custom_attribute(vendor, name)`: the attributes asked for; none asks for all |
| *Revoke* | `compromise_occurrence_date(seconds)`, or `compromised_at(when)` with a time point |
| *Modify Attribute* | `current_attribute(item)`: the value to change, of an attribute that has several |
| *Re-key* | `offset(seconds)`, `name`, `attribute(item)` |
| *Certify* | `certificate_request_type`, `certificate_request(bytes)`, `name`, `attribute(item)` |
| *Encrypt*, *Decrypt* | `cryptographic_parameters`, `iv`, `authenticated_encryption_additional_data`, and for *Decrypt* `authenticated_encryption_tag` |
| *Sign*, *Signature Verify*, *MAC*, *MAC Verify* | `cryptographic_parameters` |

The six cryptographic ones work in parts too: `first_part()` on the first
request (*Init Indicator*), `correlation_value(bytes)` with the value the
answer before gave, and `last_part()` on the last (*Final Indicator*).

For any other field, take the request with `.into_request()`, change it and
send it with `client.send(req)`.

## Retiring an object

`client.retire(id, reason)` (and `async_pool.retire(id, reason)`) is a compound
helper that safely takes a key out of service regardless of its current state:

1. Reads the object's state (*Get Attributes*), unless `known_state` is passed.
2. If *Active*, sends *Revoke* (or *Deactivate* in KMIP 3.0 when not compromised).
3. Sends *Destroy*.

```cpp
client.retire(
    key,
    kmipkit::Structures::revocation_reason(
        kmipkit::spec::RevocationReasonCode::CessationOfOperation));
```

`retire` takes the identifier as a text only, not as an `Id`: of a response, pass
`created.unique_identifier.text`. If `reason` is omitted (`std::nullopt`), `retire` defaults to
`RevocationReasonCode::CessationOfOperation`: a key that was exposed needs its own
(`KeyCompromise`), or nobody will know.
