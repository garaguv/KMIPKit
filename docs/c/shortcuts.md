# Shortcuts: the Rust calls in C

Part of the [C guide](../c-abi.md). The Rust client writes the requests
people write most in one line: `client.create_aes_key(256, KeyPurpose::Encrypt)?.name("k")
.send()`. [shortcuts.md](../shortcuts.md) lists
every such shortcut and what each fills; this page says how each is
written in C.

In C a request is a structure whose fields the program sets, so most
shortcuts are already there: Rust's `client.encrypt(key, data).iv(iv)` is
`unique_identifier`, `data` and `iv_counter_nonce` of a
`kmip_encrypt_request`. The library has a function only for the shortcuts
that fill more than their arguments:

```c
kmip_attributes *attributes = kmip_attributes_new();
kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
/* client.create_aes_key(256, KeyPurpose::Encrypt)?: a Symmetric Key, AES, 256 bits */
kmip_status status = kmip_create_request_set_aes_key(&create, attributes, 256, KMIP_KEY_PURPOSE_ENCRYPT, &error);
kmip_attributes_add_name(attributes, "backups", 0);              /* .name("backups") */
kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
if (status == KMIP_STATUS_OK) {
    status = kmip_create(client, &create, &created, &error);    /* .send() */
}
kmip_response_free(&created);
kmip_attributes_free(attributes);
```

What the functions have in common:

- **The request is the program's**, declared from its `_INIT` macro, which
  sets its size. The function fills it; the program then sends it with
  `kmip_<operation>`, puts it in a batch (`kmip_batch_add_<operation>`) or
  sends it without waiting (`kmip_async_<operation>`), as any request.
- **The list of attributes is the program's** (`kmip_attributes_new`).
  The function puts the attributes it fills first in the list and points
  the request to it; the program adds the rest before sending and frees the
  list after.
- **A refusal is a status**, `KMIP_STATUS_INVALID_ARGUMENT`, with a
  message: a request not declared from its macro, a null list, an
  algorithm of 0, an object that is not a managed object. Nothing is sent.

## Starting calls

| Rust | C |
|---|---|
| `client.create(object_type)` | `request.object_type = ...` of a `kmip_create_request` |
| `client.create_symmetric_key(algorithm, length, purpose)` | `kmip_create_request_set_symmetric_key(&request, attributes, algorithm, length, purpose, &error)` |
| `client.create_aes_key(length, purpose)` | `kmip_create_request_set_aes_key(&request, attributes, length, purpose, &error)` |
| `client.create_key_pair(algorithm, length, purpose)` | `kmip_create_key_pair_request_set_algorithm(&request, common, private, public, algorithm, length, purpose, &error)` |
| `client.create_hmac_key(hashing_algorithm, length)` | `kmip_create_request_set_hmac_key(&request, attributes, hashing_algorithm, length, &error)` |
| `client.create_rsa_key_pair(length, purpose)` | `kmip_create_key_pair_request_set_rsa(&request, common, private, public, length, purpose, &error)` |
| `client.create_ec_key_pair(curve, purpose)` | `kmip_create_key_pair_request_set_ec(&request, common, private, public, curve, purpose, &error)` |
| `client.create_key_pair_of(algorithm)` | `kmip_create_key_pair_request_set_algorithm_of(&request, common, private, public, algorithm, &error)` |
| `client.register(object)` | `kmip_register_request_set_object(&request, attributes, object, &error)`: the object type is the object's (`kmip_item_object_type`) |
| `client.register_symmetric_key(algorithm, key, usage)` | `kmip_register_request_set_symmetric_key(&request, attributes, &object, algorithm, key, usage, &error)`, with the length of the bytes after them |
| `client.register_private_key(key, usage, passphrase)` | `kmip_register_request_set_private_key(&request, attributes, &object, key, usage, passphrase, &error)`, with the length of the bytes after them |
| `client.register_public_key(key, usage)` | `kmip_register_request_set_public_key(&request, attributes, &object, key, usage, &error)`, with the length of the bytes after them |
| `client.register_certificate(certificate, usage)` | `kmip_register_request_set_certificate(&request, attributes, &object, certificate, usage, &error)`, with the length of the bytes after them |
| `client.locate()` | a `kmip_locate_request` |
| `client.get(id)` | `unique_identifier` of a `kmip_get_request` |
| `client.get_attributes(id)` | `unique_identifier` of a `kmip_get_attributes_request` |
| `client.activate(id)` | `unique_identifier` of a `kmip_activate_request` |
| `client.revoke(id, reason)` | `unique_identifier` and `revocation_reason` (`kmip_item_revocation_reason`) of a `kmip_revoke_request` |
| `client.destroy(id)` | `unique_identifier` of a `kmip_destroy_request` |
| `client.add_attribute(id, attribute)` | `unique_identifier`, `new_attribute` of a `kmip_add_attribute_request` |
| `client.set_attribute(id, attribute)` | `unique_identifier`, `new_attribute` of a `kmip_set_attribute_request` |
| `client.modify_attribute(id, attribute)` | `unique_identifier`, `new_attribute` of a `kmip_modify_attribute_request` |
| `client.delete_attribute(id, tag)` | `unique_identifier`, `attribute_reference = kmip_item_attribute_reference(tag)` (or any *Attribute Reference* item) of a `kmip_delete_attribute_request` |
| `client.re_key(id)` | `unique_identifier` of a `kmip_re_key_request` |
| `client.re_key_key_pair(private_key_id)` | `private_key_unique_identifier` of a `kmip_re_key_key_pair_request` |
| `client.certify(id)` | `unique_identifier` of a `kmip_certify_request` |
| `client.encrypt(id, data)` | `unique_identifier`, `data` of a `kmip_encrypt_request` |
| `client.decrypt(id, data)` | `unique_identifier`, `data` of a `kmip_decrypt_request` |
| `client.sign(id, data)` | `unique_identifier`, `data` of a `kmip_sign_request` |
| `client.signature_verify(id, data, signature)` | `unique_identifier`, `data`, `signature_data` of a `kmip_signature_verify_request` |
| `client.mac(id, data)` | `unique_identifier`, `data` of a `kmip_mac_request` |
| `client.mac_verify(id, data, mac)` | `unique_identifier`, `data`, `mac_data` of a `kmip_mac_verify_request` |

Where Rust takes a tag or an `AttributeReference`, C takes an item:
`kmip_item_attribute_reference(tag)` for a tag, and for a vendor's
attribute named by its vendor and name the structure of its reference,
built as any item ([vendors](vendors.md#vendor-attributes-by-vendor-and-name)).

An identifier is `request.unique_identifier.text = id` (a `kmip_id`,
[identifiers](messages.md#identifiers-kmip_id)); data is
`request.data.data` and `request.data.len` (a `kmip_data`,
[data](messages.md#data-kmip_data)).

## What programs use most

From 2.0.0 on. What each is for, and what it sends, is in
[the shortcuts of every language](../shortcuts.md#what-programs-use-most). In C each has two
halves: a function that fills the request, as the ones above, and one that reads the answer, or
checks it, by the same rules as the other languages.

| Rust | The request | The answer |
|---|---|---|
| `client.encrypt_aes_gcm(key, data)`, `client.encrypt_chacha20_poly1305(key, data)` | `kmip_encrypt_request_set_aead`, with the algorithm | `kmip_encrypted_check`: the nonce and the tag are there, whole |
| `client.decrypt_aes_gcm(encrypted)`, `client.decrypt_chacha20_poly1305(encrypted)` | `kmip_decrypt_request_set_aead`, from the response of the *Encrypt*; or `kmip_decrypt_check` and the fields, for a program that kept them. `kmip_aead_check` looks at a request that the program changed, before it is sent | `kmip_decrypted_check` |
| `client.find_by_name(name)` | `kmip_locate_request_set_name` | `kmip_located_one`: whether the first is the only one |
| `client.derive_aes_key_hkdf(..)` | `kmip_derive_key_request_set_aes_hkdf` | |
| `client.derive_aes_key_pbkdf2(..)` | `kmip_derive_key_request_set_aes_pbkdf2` | |
| `client.get_wrapped_key(key, wrapping_key)` | `kmip_get_request_set_wrapped` | `kmip_object_wrapped_key` |
| `client.register_wrapped_key(..)` | `kmip_register_request_set_wrapped_key` | |
| `client.import_wrapped_key(id, ..)` | `kmip_import_request_set_wrapped_key` | |
| `client.certify_csr(csr)` | `kmip_certify_request_set_csr` | |

Whether a server is ready for post-quantum cryptography is one call,
`kmip_post_quantum_readiness`, and `kmip_async_post_quantum_readiness` with a pool. It gives a
`kmip_readiness`, to free with `kmip_readiness_free`:

- `kmip_readiness_answer(readiness, of)` is `KMIP_READINESS_YES`, `KMIP_READINESS_NO` or
  `KMIP_READINESS_NOT_KNOWN`, of all (`KMIP_READINESS_OF_ALL`), of this connection
  (`KMIP_READINESS_OF_CONNECTION`), of what the server says of itself
  (`KMIP_READINESS_OF_SERVER`) or of *Encapsulate* and *Decapsulate*
  (`KMIP_READINESS_OF_ENCAPSULATION`);
- `kmip_readiness_explanation(readiness)` is the same in a sentence, for people.

`how` a key is wrapped is `KMIP_WRAP_MODE_PADDED`, `KMIP_WRAP_MODE_UNPADDED` or
`KMIP_WRAP_MODE_OF_THE_KEY`, the same in the three and in `kmip_object_wrapped_key`.

### What comes before

What is derived from has to be in the server, for *Derive Key* and *Active*. A key that is derived,
registered or imported does nothing until it is activated, which `kmip_attributes_add_active` does in
the same request. This stores a password and derives a key from it; a key to derive from is made with
`kmip_create_request_set_aes_key` and the same usage, and one to wrap with
`kmip_create_request_set_aes_key` and `KMIP_KEY_PURPOSE_WRAP`, which says how it wraps.

```c
static const uint8_t password[] = "correct horse battery";

kmip_item *secret = kmip_item_secret_data(
    KMIP_SECRET_DATA_TYPE_PASSWORD,
    kmip_item_key_block(KMIP_KEY_FORMAT_TYPE_OPAQUE, password, sizeof password - 1, 0, 0));
kmip_attributes *its = kmip_attributes_new(), *attributes = kmip_attributes_new();
kmip_item *parameters = NULL;
kmip_register_request store = KMIP_REGISTER_REQUEST_INIT;
kmip_register_response stored = KMIP_REGISTER_RESPONSE_INIT;
kmip_derive_key_request derive = KMIP_DERIVE_KEY_REQUEST_INIT;
kmip_derive_key_response derived = KMIP_DERIVE_KEY_RESPONSE_INIT;
/* At random, and kept to derive the same key again: salt.data. */
kmip_rng_retrieve_request random = KMIP_RNG_RETRIEVE_REQUEST_INIT;
kmip_rng_retrieve_response salt = KMIP_RNG_RETRIEVE_RESPONSE_INIT;
random.data_length = 16;
kmip_status status = kmip_register_request_set_object(&store, its, secret, &error);
kmip_attributes_add_usage(its, KMIP_CRYPTOGRAPHIC_USAGE_MASK_DERIVE_KEY);
kmip_attributes_add_active(its);
if (status == KMIP_STATUS_OK) {
    status = kmip_register(client, &store, &stored, &error);
}
if (status == KMIP_STATUS_OK) {
    status = kmip_rng_retrieve(client, &random, &salt, &error);
}
if (status == KMIP_STATUS_OK) {
    status = kmip_derive_key_request_set_aes_pbkdf2(&derive, attributes, &parameters,
                                                    &stored.unique_identifier, 256,
                                                    KMIP_KEY_PURPOSE_ENCRYPT, salt.data.data,
                                                    salt.data.len, 0, 0, &error);
}
kmip_attributes_add_active(attributes);
if (status == KMIP_STATUS_OK && kmip_derive_key(client, &derive, &derived, &error) == KMIP_STATUS_OK) {
    printf("%s\n", derived.unique_identifier.text);
}
kmip_response_free(&derived);
kmip_response_free(&salt);
kmip_response_free(&stored);
kmip_item_free(parameters);
kmip_item_free(secret);
kmip_attributes_free(attributes);
kmip_attributes_free(its);
```

A server that has several authorities, or none of its own, signs a CSR with the one whose certificate a
*Certificate Link* of the new one says: `kmip_attributes_add_item(attributes,
kmip_item_link(KMIP_LINK_TYPE_CERTIFICATE_LINK, id, version))`.

## Refinements

| Rust | C |
|---|---|
| `.name(text)` | `kmip_attributes_add_name(attributes, text, 0)` on the list the request points to (the common attributes of a key pair) |
| `.attribute(attribute)` | `kmip_attributes_add_item(attributes, item)`, or a `kmip_attributes_add_*` by tag |
| `.vendor_attribute(name, value)` | `kmip_attributes_add_item` with a `kmip_item_vendor_attribute` ([vendor attributes](vendors.md)) |
| `.usage(mask)` | `kmip_attributes_add_usage(attributes, mask)` |
| `.active()` | `kmip_attributes_add_active(attributes)`: an *Activation Date* that has passed: the object is *Active* at once |
| `.usage(private, public)` | `kmip_attributes_add_usage` on two more lists, `private_key_attributes` and `public_key_attributes` of the request |
| `.private_key_attribute(a)`, `.public_key_attribute(a)` | `kmip_attributes_add_item` on those lists |
| `.maximum_items(n)`, `.offset_items(n)` | `maximum_items`, `offset_items` (pointers to a number) of the *Locate* request |
| `.key_format(f)`, `.key_wrap_type(t)`, `.key_compression(t)`, `.wrapped_with(s)` | `key_format_type`, `key_wrap_type`, `key_compression_type`, `key_wrapping_specification` of the *Get* request |
| `.attribute(tag)` of `get_attributes` | one more `kmip_item_attribute_reference(tag)` (or any *Attribute Reference* item) in `attribute_references` |
| `.compromised_at(seconds)` | `compromise_occurrence_date` of the *Revoke* request |
| `.replacing(current)` | `current_attribute` of the *Modify Attribute* request |
| `.parameters(p)` | `cryptographic_parameters` (`kmip_item_cryptographic_parameters`) |
| `.iv(bytes)`, `.additional_data(bytes)`, `.tag(bytes)` | `iv_counter_nonce`, `authenticated_encryption_additional_data`, `authenticated_encryption_tag` |
| `.first_part()`, `.next_part(value)`, `.last_part()` | `init_indicator`, `correlation_value`, `final_indicator` ([data in several parts](cryptography.md#data-in-several-parts)) |
| `.asynchronous(i)`, `.extension_field(item)`, a setting of the call | a `kmip_call`, sent with `kmip_send_with` ([more than the fields of a request](messages.md#more-than-the-fields-of-a-request)) |
| `.validate()`, `.preview()` | `kmip_request_validate`, `kmip_request_preview` ([diagnostics](diagnostics.md)) |
| `.into_request()`, then a batch | the request itself, given to `kmip_batch_add_<operation>` ([batches](batches.md)) |
| `.with(change)` | any field of the request |

## The functions

| Function | Fills | Fails when |
|---|---|---|
| `kmip_create_request_set_symmetric_key` | `object_type` *Symmetric Key*; *Cryptographic Algorithm* and *Cryptographic Length* first in `attributes`; `attributes` | the request has no size, `attributes` is null, the algorithm is 0 |
| `kmip_create_request_set_aes_key` | the same, with AES | as above |
| `kmip_create_key_pair_request_set_algorithm` | *Cryptographic Algorithm* and *Cryptographic Length* first in the common attributes; `common_attributes` | as above |
| `kmip_register_request_set_object` | `object`, its `object_type`, and `attributes` if not null | the request has no size, `object` is null or not a managed object |
| `kmip_attributes_add_usage` | the attribute *Cryptographic Usage Mask* | the list is null (false) |
| `kmip_item_attribute_reference` | an *Attribute Reference* item to the attribute of a tag, a standard one or one with a tag of a vendor | the tag is not a tag (null) |
| `kmip_item_object_type` | the `KMIP_OBJECT_TYPE_*` of an object item | 0 for anything else |
| `kmip_link_tag` | the tag of the attribute a link of a type is in a version: `KMIP_TAG_LINK` in 2.x, the attribute of its kind in 3.0 | the type has no attribute in 3.0, or the version is not known (0) |
| `kmip_item_link`, `kmip_item_link_to` | the attribute of a link for a version, to an identifier or to one of any kind | as above (null) |
| `kmip_item_copy_linked_id` | the linked object with the kind of its identifier | as below (false) |
| `kmip_item_link_type`, `kmip_item_copy_linked_object` | the *Link Type* and the linked object of a link attribute, in either form | the item is not a link (0, null); the identifier has a zero byte (null) |

The header documents each.

## Retiring an object: `kmip_retire`

Rust's `client.retire(id, reason)` is `kmip_retire`: not a shortcut of
one request but a convenience over three standard operations. It reads
the object's *State* (*Get Attributes*), revokes it only if it is Active
(*Revoke*, with the reason; in KMIP 3.0, where *Revoke* always makes the
object Compromised, *Deactivate* unless the reason is a compromise), and
destroys it (*Destroy*), whose response it fills; a `state` other than 0 (`KMIP_STATE_*`) saves the *Get
Attributes*. [The life of a key](keys.md#the-life-of-a-key) shows it, and
[shortcuts.md](../shortcuts.md#retiring-an-object) says why it exists.

```c
kmip_item *reason =
    kmip_item_revocation_reason(KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION, NULL);
kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
kmip_status status = kmip_retire(client, &(kmip_id){.text = key}, reason, 0, &destroyed, &error);
kmip_response_free(&destroyed);
kmip_item_free(reason);
```

Through an asynchronous pool, `kmip_async_retire(pool, &(kmip_id){.text = key}, reason, 0,
completion, user, &error)` returns once it has read its arguments (the
reason can be freed then); the pool sends the requests one after the
other on one of its connections, and calls `completion` with a `const
kmip_destroy_response *` when *Destroy* is answered, or with the error of
the first request that failed. Retire has no request of its own, so it
cannot be added to a batch ([where retire is](../shortcuts.md#where-retire-is)).

## Rotating a key or a pair in one call: `kmip_rotate_key`

From 2.0.0 on. It replaces a key, or a pair by its private key, with a new one that takes its name, and fills a
`kmip_rotated_key`, freed with `kmip_response_free`. Without blocking, `kmip_async_rotate_key`. Read first
[what it does and what it does not](../shortcuts.md#rotating-a-key-or-a-pair-in-one-call).

| Field of `kmip_rotated_key` | What it is |
|---|---|
| `unique_identifier`, `state` | The new key, and its state (0 if it could not be read, as the other states). |
| `is_pair`, `public_key`, `public_state` | Whether it is a pair, and then the new public key and its state. |
| `replaced`, `replaced_state` | The old key, and the state that the server left it in. |
| `replaced_public_key`, `replaced_public_state` | The same of the old public key. |
| `problems` | What is not as it should be: a `kmip_key_problem` each, with its `kind` and its `message`. |

| `kind` of a problem | What it says |
|---|---|
| `KMIP_KEY_PROBLEM_NAME_NOT_MOVED` | The new key has not a name of the old one. |
| `KMIP_KEY_PROBLEM_NOT_ACTIVE` | The new key is not *Active*. |
| `KMIP_KEY_PROBLEM_DATES` | A date of the new key that stops it from protecting data has passed. |
| `KMIP_KEY_PROBLEM_UNREAD` | Something could not be read. |
| `KMIP_KEY_PROBLEM_NOT_AS_REPLACED` | The new key is not as the old one, or is the old one. It was not activated. |

## Destroying an object and all trace of it: `kmip_plan_purge`, `kmip_purge`

From 2.0.0 on, over KMIP 3.0. `kmip_plan_purge` only reads, and says what would be done; `kmip_purge` does it if the server and the object are still those of the plan
([what it compares](../shortcuts.md#destroying-an-object-and-all-trace-of-it)).

> [!WARNING]
> **A purge destroys the object for ever**, and the record that it existed: what only that key opens is lost, and
> every key that was wrapped with it. KMIP has no request that compares and destroys: an object that another program
> begins to use in the moment between the last look and *Destroy* is destroyed all the same. While a purge runs,
> nobody else should change it. What stays, and what else can go wrong, is in [the page of every
> language](../shortcuts.md#destroying-an-object-and-all-trace-of-it).

```c
kmip_purge_plan plan = KMIP_PURGE_PLAN_INIT;
kmip_status status = kmip_plan_purge(client, &(kmip_id){.text = key}, NULL, NULL, &plan, &error);
if (status == KMIP_STATUS_OK) {
    puts(plan.text);
    kmip_purged purged = KMIP_PURGED_INIT; /* only once somebody has looked at the plan */
    status = kmip_purge(client, &plan, NULL, &purged, &error);
    printf("%s\n", purged.confirmed ? "gone" : "not confirmed");
    kmip_response_free(&purged);
}
kmip_response_free(&plan);
```

| Field of `kmip_purge_plan` | What it is |
|---|---|
| `plan` | The plan as bytes: all that `kmip_purge` reads of it. |
| `text` | All of it as text, for a person. |
| `kmip_version`, `vendor_identification`, `server_name`, `server_serial_number` | The connection, and who the server says it is. |
| `unique_identifier`, `object_type`, `initial_date`, `state`, `names`, `cryptographic_algorithm`, `cryptographic_length` | The object. The date is in seconds since 1970. |
| `links` | What it is linked to, which stays: a `kmip_purge_link` each, with `link_type` and `object`. |
| `reason_code`, `reason_message` | Why, if the program said it. |
| `steps` | What would be asked for, in order. |

`kmip_purged` has `unique_identifier`, `done` (as in an error) and `confirmed`: whether the server says after it that
there is no such object. If anything is not as in the plan it is `KMIP_STATUS_PLAN_CHANGED`, and nothing was touched.

Through an asynchronous pool, `kmip_async_plan_purge` and `kmip_async_purge`. What their completion receives is lent
for the call: copy the bytes of `plan` to purge with them. A purge that is cancelled sends no other step, and its error
has what was done.

## Batches

Rust starts a batch from the client, `client.batch()`, and C does the
same, `kmip_batch_new(client)`, as the other languages do
([the table of every language](../shortcuts.md#a-batch-in-every-language)).

## Where they are tested

The functions are tested, with the request each fills compared with the
one written field by field, in `crates/kmipkit-ffi/tests/c/abi.c`
(`test_shortcuts`); `test_shortcuts_round_trip` sends what they fill to
the test server: a key registered with `kmip_register_request_set_object`,
found by name, activated, used to encrypt and decrypt, given an attribute
and deleted by the reference of `kmip_item_attribute_reference`, revoked,
and destroyed with `kmip_retire`. *Create* with `kmip_create_request_set_aes_key` is what the
quickstart sends to the test server in the same tests. *Set Attribute*
and *Modify Attribute*, which are request fields only, are not sent to it
from C.
