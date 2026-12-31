# Shortcuts

Part of the [Rust guide](../rust.md). The Rust client starts each request
with a *call*: a method that takes what the operation needs, refined by
more methods, and sent with `send`:

```rust
use kmipkit::spec::CryptographicUsageMask;

let created = client
    .create_aes_key(256)                 // Create, Symmetric Key, AES, 256 bits
    .name("backups")                     // + Name
    .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
    .send()?;
```

A shortcut builds the same request the request form builds
([requests](requests.md)). What each fills besides its arguments, the
same in every language, is in
[shortcuts.md](../shortcuts.md#what-the-shortcuts-fill); how each is
written in C, Java, C#, C++, Python, Go and Node.js, in
[shortcuts.md](../shortcuts.md).

The Rust client has a call for each of the 64 operations a client sends.
The bindings have the starts below marked "all", the ones programs write most,
with their refinements. Java, C#, C++ and Go have the other calls
too, from 1.6.0 on, with the same arguments; in Python and Node.js the method of
each operation takes every field. Every call,
with the arguments it always needs, is in [operations](operations.md), and
in the rustdoc of `kmipkit::Client`.

## Starting calls

| Rust | Builds | Bindings |
|---|---|---|
| `create(object_type)` | *Create* of that object type | all |
| `create_symmetric_key(algorithm, length)` | *Create*: see [what it fills](../shortcuts.md#what-the-shortcuts-fill) | all |
| `create_aes_key(length)` | *Create*: see [what it fills](../shortcuts.md#what-the-shortcuts-fill) | all |
| `create_key_pair(algorithm, length)` | *Create Key Pair*: see [what it fills](../shortcuts.md#what-the-shortcuts-fill) | all |
| `create_aes_key_for(length, purpose)` | *Create*: see [keys made for one thing](keys.md#keys-made-for-one-thing) | all |
| `create_hmac_key(hashing_algorithm, length)` | *Create*: see [keys made for one thing](keys.md#keys-made-for-one-thing) | all |
| `create_rsa_key_pair(length, purpose)` | *Create Key Pair*: see [keys made for one thing](keys.md#keys-made-for-one-thing) | all |
| `create_ec_key_pair(curve, purpose)` | *Create Key Pair*: see [keys made for one thing](keys.md#keys-made-for-one-thing) | all |
| `create_key_pair_of(algorithm)` | *Create Key Pair*: see [keys made for one thing](keys.md#keys-made-for-one-thing) | all |
| `register(object)` | *Register* of the object, its type read from it | all |
| `register_symmetric_key(algorithm, key, usage)` | *Register*: see [keys and certificates of a file](keys.md#keys-and-certificates-of-a-file) | all |
| `register_private_key(key, usage, passphrase)` | *Register*: see [keys and certificates of a file](keys.md#keys-and-certificates-of-a-file) | all |
| `register_public_key(key, usage)` | *Register*: see [keys and certificates of a file](keys.md#keys-and-certificates-of-a-file) | all |
| `register_certificate(certificate, usage)` | *Register*: see [keys and certificates of a file](keys.md#keys-and-certificates-of-a-file) | all |
| `locate()` | *Locate*, with no condition yet | all |
| `get(id)` | *Get* | all |
| `get_attributes(id)` | *Get Attributes*: all of them, or those asked with `.attribute(tag)` (a tag, the name of a vendor attribute, or an *Attribute Reference*) | all |
| `activate(id)` | *Activate* | all |
| `revoke(id, reason)` | *Revoke*, with a *Revocation Reason* | all |
| `destroy(id)` | *Destroy* | all |
| `add_attribute(id, attribute)` | *Add Attribute* | all |
| `set_attribute(id, attribute)` | *Set Attribute* | all |
| `modify_attribute(id, attribute)` | *Modify Attribute* | all |
| `delete_attribute(id, tag)` | *Delete Attribute* of an attribute, by its tag, by the name of a vendor attribute, or by its *Attribute Reference* | all |
| `re_key(id)` | *Re-key* | all |
| `re_key_key_pair(private_key_id)` | *Re-key Key Pair* | all |
| `certify(id)` | *Certify* of a public key | all |
| `encrypt(id, data)` | *Encrypt* | all |
| `decrypt(id, data)` | *Decrypt* | all |
| `sign(id, data)` | *Sign* | all |
| `signature_verify(id, data, signature)` | *Signature Verify* | all |
| `mac(id, data)` | *MAC* | all |
| `mac_verify(id, data, mac)` | *MAC Verify* | all |
| `import(id, object)`, `export(id)`, `check(id)`, `archive(id)`, `recover(id)`, `obtain_lease(id)`, `get_usage_allocation(id, count)`, `deactivate(id)`, `obliterate(id)`, `re_certify(id)`, `derive_key(...)`, `create_split_key(...)`, `join_split_key(...)`, `validate()`, `re_provision()`, `create_user()`, `create_group()`, `create_credential(...)` | the operation of the same name | Rust only: the request form |
| `get_attribute_list(id)`, `adjust_attribute(id, tag, adjustment)` | the operation of the same name | Rust only: the request form |
| `hash(parameters, data)`, `rng_retrieve(length)`, `rng_seed(seed)`, `encapsulate(id)`, `decapsulate(id, data)` | the operation of the same name | Rust only: the request form |
| `discover_versions()`, `query(functions)`, `ping()`, `log(text)`, `login()`, `delegated_login(rights)`, `logout(ticket)`, `set_defaults(...)`, `set_constraints(...)`, `get_constraints()`, `set_endpoint_role(role)`, `pkcs11(function)`, `interop(function, id)`, `poll(value)`, `cancel(value)`, `process(value)`, `query_asynchronous_requests()` | the operation of the same name | Rust only: the request form |

## Refinements

| Rust | On | Fills | Bindings |
|---|---|---|---|
| `.name(text)` | `create`, `create_symmetric_key`, `create_aes_key`, `register`, `locate`, `re_key`, `certify`. | *Name* | all |
| `.name(private, public)` | `create_key_pair` | a *Name* for each key: in KMIP a name is of one object only | all |
| `.attribute(attribute)` | the same, and `create_key_pair` (for both keys) | one more attribute | all |
| `.vendor_attribute(name, value)` | the same | a [vendor attribute](vendors.md), by its name | all |
| `.usage(mask)` | `create`, `create_symmetric_key`, `create_aes_key`, `register` | *Cryptographic Usage Mask* | all |
| `.usage(private, public)` | `create_key_pair` | a usage mask for each key | all |
| `.active()` | *Create*, *Create Key Pair*, *Register* | an *Activation Date* that has passed: the object is *Active* at once | all |
| `.private_key_attribute(a)`, `.public_key_attribute(a)` | `create_key_pair` | an attribute for one key | all |
| `.maximum_items(n)`, `.offset_items(n)` | `locate` | *Maximum Items*, *Offset Items* | all |
| `.key_format(format)`, `.key_wrap_type(type)`, `.key_compression(type)`, `.wrapped_with(specification)` | `get` | *Key Format Type*, *Key Wrap Type*, *Key Compression Type*, *Key Wrapping Specification* | all |
| `.attribute(tag)` | `get_attributes` | one more *Attribute Reference* | all |
| `.compromised_at(seconds)` | `revoke` | *Compromise Occurrence Date* | all |
| `.replacing(current)` | `modify_attribute` | *Current Attribute* | all |
| `.parameters(parameters)` | `encrypt`, `decrypt`, `sign`, `signature_verify`, `mac`, `mac_verify` | *Cryptographic Parameters* | all |
| `.iv(bytes)` | `encrypt`, `decrypt` | *IV/Counter/Nonce* | all |
| `.additional_data(bytes)` | `encrypt`, `decrypt` | *Authenticated Encryption Additional Data* | all |
| `.tag(bytes)` | `decrypt` | *Authenticated Encryption Tag* | all |
| `.first_part()`, `.next_part(value)`, `.last_part()` | the same six | *Init Indicator*, *Correlation Value*, *Final Indicator* | all |
| `.asynchronous(indicator)`, `.extension_field(item)`, `.message_extension(extension)`, `.client_correlation_value(text)`, a setting of the call (`.mask_names(...)`...) | every call | what the message says besides the request ([profiles.md](../profiles.md)) | all, as each binding gives what a request is sent with |
| `.timeout(limit)` | every call | nothing: how long this exchange may take ([connecting](connecting.md#timeouts-retries-and-reconnection)) | all, as each binding gives what a request is sent with |
| `.validate()`, `.preview()`, `.request()`, `.into_request()`, `.with(change)`, `.send()` | every call | nothing: they check, show, give or send the request | all, as each binding validates, previews and sends a request |
| one method per attribute (`.extractable(false)`, `.contact_information(...)`; the trait `WithAttributes`) | the calls that take attributes | that attribute | Rust only: the bindings add attributes with `Attributes` by tag, or `.attribute(item)` |
| `.name(text)` and `.attribute(attribute)` on `import`, `derive_key`, `create_split_key`, `join_split_key`, `re_certify`, `create_user`, `create_group` and `create_credential`, `.parameters(...)` on `encapsulate` and `decapsulate`, `.first_part()`, `.next_part(value)` and `.last_part()` on `hash`, `.key_format`... on `export`, `.replace_existing()` on `import`, `.usage(mask)` on `check` and `derive_key`, `.of(id)` on `create_split_key`, `.by(amount)` on `adjust_attribute`, `.lease_time(...)` and `.request_count(n)` on the logins, `.input(...)` and `.correlation_value(...)` on `pkcs11` | the calls that are Rust only | their field | Rust only |

A batch takes requests: in Rust `call.into_request()`, in each binding the
request its shortcut builds (each guide shows how).

## Retiring an object

`client.retire(id, reason)` is not the shortcut of one request: it sends
up to three, each in a message of its own (*Get Attributes* of the
*State*; *Revoke* only if the object is Active, or in KMIP 3.0
*Deactivate* unless the reason is a compromise; *Destroy*), and returns
the *Destroy* response. `.state(state)` gives the state the program knows
and saves the first. `kmipkit::aio::Client` has it too, with each request
awaited. It has no request to put in a batch. The equivalents are
`kmip_retire` in C, `client.retire` in Java, C++, Python and Node.js, and
`client.Retire` in C# and Go. The example and what each state does are in
[the life of a key](keys.md#the-life-of-a-key); why it exists, in
[shortcuts.md](../shortcuts.md#retiring-an-object).
