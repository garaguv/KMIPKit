# Shortcuts

Part of the [C++ guide](../cpp.md). See also [the shortcuts, language by
language](../shortcuts.md).

The operations used most often have fluent builder methods directly on
`kmipkit::Client` and `kmipkit::AsyncPool`. Each builder fills the underlying
request struct, lets you refine fields with chained methods, and sends the
request with `.send()` (returning `Response` on `Client` or
`std::future<Response>` on `AsyncPool`). Before sending, inspect or check any
shortcut with `.validate()`, `.preview()`, and `.request()`. The identifier may be a text
or an `Id`, such as `Batch::id_placeholder()`.

A shortcut that is kept is sent where its client was open when it was made,
also if the client has moved since; if that was closed or destroyed, it throws
`LibraryError` and sends nothing.

```cpp
auto key = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt)
    .name("billing")
    .send()
    .unique_identifier;

client.activate(key).send();
kmipkit::CryptographicParameters gcm{};
gcm.block_cipher_mode = kmipkit::spec::BlockCipherMode::GCM;
gcm.iv_length = 96; // in bits
gcm.tag_length = 16; // in bytes: GCM needs both
gcm.random_iv = true; // the server makes the IV
auto enc = client.encrypt(key, data).cryptographic_parameters(gcm).send();
```

## The shortcuts

| Shortcut | Operation | Example |
|---|---|---|
| `create(object_type)` | Create | `client.create(spec::ObjectType::SymmetricKey).send()` |
| `create_symmetric_key(alg, bits, purpose)` | Create | `client.create_symmetric_key(spec::CryptographicAlgorithm::AES, 256, kmipkit::KeyPurpose::Encrypt).send()` |
| `create_aes_key(bits, purpose)` | Create | `client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).name("k").send()` |
| `create_key_pair(alg, bits, purpose)` | Create Key Pair | `client.create_key_pair(spec::CryptographicAlgorithm::RSA, 2048, kmipkit::KeyPurpose::Sign).send()` |
| `create_hmac_key(hashing_algorithm, length)` | Create | `client.create_hmac_key(hashing_algorithm, length).send()` |
| `create_rsa_key_pair(length, purpose)` | Create Key Pair | `client.create_rsa_key_pair(length, purpose).send()` |
| `create_ec_key_pair(curve, purpose)` | Create Key Pair | `client.create_ec_key_pair(curve, purpose).send()` |
| `create_key_pair_of(algorithm)` | Create Key Pair | `client.create_key_pair_of(algorithm).send()` |
| `register_object(object)` | Register | `client.register_object(std::move(obj)).name("imported").send()` |
| `register_symmetric_key(algorithm, key, usage)` | Register | `client.register_symmetric_key(algorithm, key, usage).send()` |
| `register_private_key(key, usage, passphrase)` | Register | `client.register_private_key(key, usage, passphrase).send()` |
| `register_public_key(key, usage)` | Register | `client.register_public_key(key, usage).send()` |
| `register_certificate(certificate, usage)` | Register | `client.register_certificate(certificate, usage).send()` |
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
`.extension(item)`, `.asynchronous(indicator)`, `.exchange_timeout(...)`,
`.client_correlation_value(...)`, `.header_fields(...)` and
`.message_extension(extension)`.

Each builder has methods for the fields of its own request:

| Builder of | Its methods |
|---|---|
| *Create* | `active`, `name`, `usage`, `object_group`, `attribute(item)`, `attributes(list)`, `protection_storage_masks` |
| *Create Key Pair* | `active`, `name(private, public)`, `curve`, `usage(private, public)`, `common_attribute(item)` (or `attribute`), `private_attribute(item)`, `public_attribute(item)` |
| *Register* | `active`, `object_type`, `name`, `usage`, `attribute(item)`, `attributes(list)` |
| *Locate* | `name`, `object_type`, `state`, `cryptographic_algorithm`, `object_group`, `attribute(item)`, `maximum_items`, `offset_items`, `storage_status_mask` |
| *Get* | `key_format_type`, `key_wrap_type`, `key_compression_type`, `key_wrapping_specification` |
| *Get Attributes* | `attribute(tag)`, `attribute({vendor, name})`, `attribute(reference)`: the attributes asked for; none asks for all |
| *Revoke* | `compromise_occurrence_date(seconds)`, or `compromised_at(when)` with a time point |
| *Modify Attribute* | `current_attribute(item)`: the value to change, of an attribute that has several |
| *Re-key* | `offset(seconds)`, `name`, `attribute(item)` |
| *Certify* | `certificate_request_type`, `certificate_request(bytes)`, `name`, `attribute(item)` |
| *Encrypt*, *Decrypt* | `cryptographic_parameters`, `iv`, `authenticated_encryption_additional_data`, and for *Decrypt* `authenticated_encryption_tag` |
| *Sign*, *Signature Verify*, *MAC*, *MAC Verify* | `cryptographic_parameters` |

The six cryptographic ones work in parts too: `first_part()` on the first
request (*Init Indicator*), `correlation_value(bytes)` with the value the
answer before gave, and `last_part()` on the last (*Final Indicator*).

For any other field, `.with([](auto& request) { ... })` changes the request, from
1.6.0 on; or take it with `.into_request()`, change it and send it with
`client.send(req)`.

## The other operations

From 1.6.0 on there is one for each other operation too, which takes what Rust's
takes. It gives an `OperationCall`: any other field is set with
`.with([](auto& request) { ... })`.

| Rust | C++ |
|---|---|
| `derive_key(object_type, id, derivation_method, derivation_parameters)` | `derive_key(object_type, id, derivation_method, derivation_parameters)` |
| `re_certify(id)` | `re_certify(id)` |
| `check(id)` | `check(id)` |
| `get_attribute_list(id)` | `get_attribute_list(id)` |
| `obtain_lease(id)` | `obtain_lease(id)` |
| `get_usage_allocation(id, usage_limits_count)` | `get_usage_allocation(id, usage_limits_count)` |
| `archive(id)` | `archive(id)` |
| `recover(id)` | `recover(id)` |
| `validate()` | `validate()` |
| `query(query_functions)` | `query(query_functions)` |
| `cancel(correlation_value)` | `cancel(correlation_value)` |
| `poll(correlation_value)` | `poll(correlation_value)` |
| `put(id, object)` | `put(id, object)` |
| `notify(id, attributes)` | `notify(id, attributes)` |
| `discover_versions()` | `discover_versions()` |
| `rng_retrieve(data_length)` | `rng_retrieve(data_length)` |
| `rng_seed(data)` | `rng_seed(data)` |
| `hash(cryptographic_parameters, data)` | `hash(cryptographic_parameters, data)` |
| `create_split_key(split_key_parts, split_key_threshold, split_key_method)` | `create_split_key(split_key_parts, split_key_threshold, split_key_method)` |
| `join_split_key(object_type, unique_identifiers)` | `join_split_key(object_type, unique_identifiers)` |
| `import(id, object)` | `import_object(id, object)` |
| `export(id)` | `export_object(id)` |
| `log(log_message)` | `log(log_message)` |
| `login()` | `login()` |
| `logout(ticket)` | `logout(ticket)` |
| `delegated_login(rights)` | `delegated_login(rights)` |
| `adjust_attribute(id, attribute_reference, adjustment_type)` | `adjust_attribute(id, attribute_reference, adjustment_type)` |
| `set_endpoint_role(endpoint_role)` | `set_endpoint_role(endpoint_role)` |
| `pkcs11(function)` | `pkcs11(number)` |
| `interop(interop_function, interop_identifier)` | `interop(interop_function, interop_identifier)` |
| `re_provision()` | `re_provision()` |
| `set_defaults(defaults_information)` | `set_defaults(defaults_information)` |
| `set_constraints(constraints)` | `set_constraints(constraints)` |
| `get_constraints()` | `get_constraints()` |
| `query_asynchronous_requests()` | `query_asynchronous_requests()` |
| `process(correlation_value)` | `process(correlation_value)` |
| `ping()` | `ping()` |
| `obliterate(id)` | `obliterate(id)` |
| `create_user()` | `create_user()` |
| `create_group()` | `create_group()` |
| `create_credential(credential_type, credential)` | `create_credential(credential_type, credential)` |
| `deactivate(id)` | `deactivate(id)` |
| `encapsulate(id)` | `encapsulate(id)` |
| `decapsulate(id, data)` | `decapsulate(id, data)` |

The *Object Type* of `import_object` is read from the object, that of
`create_split_key` is *Split Key*, and the *Put Function* of `put` is *New*. The
first argument has its type written: what is only between braces,
`client.check({...})`, is the request.

## What programs use most

From 2.0.0 on. What each sends, and what it does not say, is in
[the shortcuts of every language](../shortcuts.md#what-programs-use-most).

| What | Call |
|---|---|
| Encrypt, AES-GCM | `client.encrypt_aes_gcm(key, data)` |
| Decrypt it | `client.decrypt_aes_gcm(encrypted)` |
| Encrypt, ChaCha20-Poly1305 | `client.encrypt_chacha20_poly1305(key, data)` |
| Decrypt it, ChaCha20-Poly1305 | `client.decrypt_chacha20_poly1305(encrypted)` |
| An object by its name | `client.find_by_name(name)` |
| An AES key by HKDF | `client.derive_aes_key_hkdf(key, length, purpose, salt, info)` |
| An AES key by PBKDF2 | `client.derive_aes_key_pbkdf2(password, length, purpose, salt)` |
| A key wrapped with another, read | `client.get_wrapped_key(key, wrapping_key)` |
| The same, registered | `client.register_wrapped_key(algorithm, length, wrapped, wrapping_key, usage)` |
| The same, imported | `client.import_wrapped_key(id, algorithm, length, wrapped, wrapping_key, usage)` |
| A certificate for a CSR | `client.certify_csr(csr)` |
| Is the server ready for post-quantum | `client.post_quantum_readiness()` |

`encrypt_aes_gcm` gives an `EncryptedData` (`key`, `iv`, `data`, `tag`), which decrypting takes;
`find_by_name` a `Found` (`one`, `all`); and `post_quantum_readiness` a `PostQuantumReadiness`
(`ready`, `connection`, `server`, `encapsulation`, `explanation`), where `std::nullopt` is *not
known*. But for the last one, `.send()` sends them. The derived key is a `DeriveKeyCall` and the
imported one an `ImportCall`, with `.name(text)`, `.attribute(item)` and `.active()`. An `AsyncPool`
has them too.

How a key is wrapped is a `WrapMode`, the last argument of the three: `Padded` without it, `Unpadded`
or `OfTheKey`.

### What comes before

What is derived from has to be in the server, for *Derive Key* and *Active*. A key that is derived,
registered or imported does nothing until it is activated, which `.active()` does in the same request. A
server that has several authorities, or none of its own, signs a CSR with the one whose certificate a
*Certificate Link* of the new one says.

```cpp
namespace spec = kmipkit::spec;
using kmipkit::KeyPurpose;
using Bytes = std::vector<std::uint8_t>;

// The password, stored in the server; and an AES key derived from it. The salt, of 16 bytes at
// random, is kept to derive the same key again.
const Bytes password{'c', 'o', 'r', 'r', 'e', 'c', 't', ' ', 'h', 'o', 'r', 's', 'e'};
const auto secret = kmipkit::Structures::secret_data(
    spec::SecretDataType::Password,
    kmipkit::Structures::key_block(spec::KeyFormatType::Opaque, password));
const auto stored = client.register_object(secret)
                        .usage(spec::CryptographicUsageMask::DeriveKey).active().send().unique_identifier;
const Bytes salt = client.rng_retrieve(16).send().data.bytes();
const auto of_password =
    client.derive_aes_key_pbkdf2(stored, 256, KeyPurpose::Encrypt, salt).active().send().unique_identifier;

// A key to derive others from, and one of them.
const auto parent = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt)
                        .usage(spec::CryptographicUsageMask::DeriveKey).active().send().unique_identifier;
const Bytes info{'i', 'n', 'v', 'o', 'i', 'c', 'e', 's'};
const auto for_invoices =
    client.derive_aes_key_hkdf(parent, 256, KeyPurpose::Encrypt, {}, info).active().send().unique_identifier;

// A key to wrap others with; and one of them, read wrapped with it and stored again.
const auto wrapping_key =
    client.create_aes_key(256, KeyPurpose::Wrap).active().send().unique_identifier;
const Bytes wrapped = client.get_wrapped_key(for_invoices, wrapping_key).send();
const auto usage = spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt;
const auto copied =
    client.register_wrapped_key(spec::CryptographicAlgorithm::AES, 256, wrapped, wrapping_key, usage)
        .active().send().unique_identifier;

// A certificate for the request, the bytes of a file, signed by an authority of the server.
const Bytes csr;
const auto certificate =
    client.certify_csr(csr)
        .attribute(kmipkit::Structures::link(
            spec::LinkType::CertificateLink, "the authority", client.version()))
        .send().unique_identifier;
```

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

`retire` takes a text or an `Id`: of a response, pass `created.unique_identifier`, which
may be a *Reference* of KMIP 3.0. A key that was exposed needs its own reason
(`KeyCompromise`), or nobody will know.

## Rotating a key or a pair in one call

From 2.0.0 on. `client.rotate_key(key)` replaces a key, or a pair by its private key, with a new one that takes its name
([what it does and what it does not](../shortcuts.md#rotating-a-key-or-a-pair-in-one-call)).

> [!WARNING]
> **Keep with the data the identifier of the key that encrypted it**: after this the name leads to the new key. And
> **look at the problems**: once the new key is made the call does not fail.

```cpp
const auto rotated = client.rotate_key(key);
for (const auto& problem : rotated.problems) {
    std::cerr << problem.message << '\n';
}
```

The key may be a name too: `Id::by_name("payments")`. `RotatedKey` has `unique_identifier`, `public_key`, `state`, `public_state`, `replaced`, `replaced_public_key`, `replaced_state`, `replaced_public_state` (empty for what is not of a pair, or could not be read) and `problems`, a `KeyProblem` each: its `message`, and its `kind`, a `KeyProblemKind`. It takes `CallOptions` too. `AsyncPool` has it, which gives a `std::future`.

## Destroying an object and all trace of it

From 2.0.0 on, over KMIP 3.0. `client.plan_purge(id)` only reads, and says what would be done; `client.purge(plan)` does it if the server and the object are still those of the plan
([what it compares](../shortcuts.md#destroying-an-object-and-all-trace-of-it)).

> [!WARNING]
> **A purge destroys the object for ever**, and the record that it existed: what only that key opens is lost, and
> every key that was wrapped with it. KMIP has no request that compares and destroys: an object that another program begins to use in the moment between the
> last look and *Destroy* is destroyed all the same. While a purge runs, nobody else should change it. What stays,
> and what else can go wrong, is in [the page of every
> language](../shortcuts.md#destroying-an-object-and-all-trace-of-it).

```cpp
const auto plan = client.plan_purge(key);
std::cout << plan << std::endl;
const auto purged = client.purge(plan); // only once somebody has looked at the plan
std::cout << std::boolalpha << purged.confirmed << std::endl;
```

`PurgePlan` has `kmip_version`, `vendor_identification`, `server_name`, `server_serial_number`, `unique_identifier`, `object_type`, `initial_date`, `state`, `names`, `cryptographic_algorithm`, `cryptographic_length`, `links`, `reason_code`, `reason_message`, `steps` (the names of KMIP; the date in seconds since 1970), and `text`, for a person to read. Its links are `PurgeLink`: `link_type` and `object`. `Purged` has `unique_identifier`, `done` and `confirmed`: whether the server says after it that there is no such object. If anything is not as in the plan it is `PlanChangedError`, and nothing was touched; if it stopped half way the error has `values()->interrupted`, with what was done. Both take `CallOptions`, and the plan a reason too. `AsyncPool` has both, which give a `std::future`.
