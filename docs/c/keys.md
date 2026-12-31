# Keys, certificates and attributes

Part of the [C guide](../c-abi.md). The tasks a program has with the
objects a KMIP server keeps: making them, finding them, changing their
state, reading and changing their attributes, and getting them in and
out.

In the fragments, `client` is a connection, `error` a `kmip_error *` that
starts null, and `key`, `id`, `public_key` and `wrapping_key` identifiers
(`const char *`). Each fragment frees what it makes; how that works is in
[memory](memory.md). The programs they come from are in
[`crates/kmipkit-ffi/examples`](../../crates/kmipkit-ffi/examples/README.md)
and run against any KMIP server.

The test server of the repository answers *Create* (of symmetric keys),
*Register*, *Get*, *Get Attributes*, *Locate*, *Activate*, *Revoke*,
*Deactivate*, *Destroy*, *Re-key*, *Re-key Key Pair*, and *Add*, *Set*,
*Modify* and *Delete Attribute*
([what it does](../testing.md#the-fake-server)). The C tests
(`tests/c/abi.c`) run *Create*, *Register*, *Get*, *Get Attributes*,
*Locate*, *Activate*, *Revoke*, *Destroy*, and *Add* and *Delete Attribute*
against it. Of the rules of the states it checks only that *Encrypt* and
*Decrypt* need an Active key, and it has no *Create Key Pair*, *Certify*
or wrapping.
The programs this page comes from were run against a real server
([which, and when](../../crates/kmipkit-ffi/examples/README.md#tested-against));
every fragment here is compiled by the tests.

## The life of a key

The whole program is
[`key_lifecycle.c`](../../crates/kmipkit-ffi/examples/key_lifecycle.c).

**Create.** The server makes the key; it never has to leave it. The usage
mask says what the key may do, and the server refuses the rest.
`kmip_create_request_set_aes_key` fills the request as Rust's
`client.create_aes_key(256)` does: a *Symmetric Key*, with *Cryptographic
Algorithm* AES and *Cryptographic Length* 256 first in the list of
attributes, to which the program adds the rest
([shortcuts](shortcuts.md)).

```c
kmip_attributes *attributes = kmip_attributes_new();
kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
kmip_status status = kmip_create_request_set_aes_key(&request, attributes, 256, &error);
kmip_attributes_add_name(attributes, "payments-2027", KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                          KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);

kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
char made[128] = "";
if (status == KMIP_STATUS_OK &&
    kmip_create(client, &request, &created, &error) == KMIP_STATUS_OK) {
    /* The identifier belongs to the response: copy it to keep it. */
    if ((size_t)snprintf(made, sizeof made, "%s", created.unique_identifier.text) >= sizeof made) {
        made[0] = '\0'; /* longer than the room for it: never use one that was cut */
    }
}
kmip_response_free(&created);
kmip_attributes_free(attributes);
```

Written field by field, the same request is:

```c
kmip_attributes *attributes = kmip_attributes_new();
kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
kmip_attributes_add_name(attributes, "payments-2027", KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                         KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                             KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);

kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
request.attributes = attributes;
kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
kmip_status status = kmip_create(client, &request, &created, &error);
kmip_response_free(&created);
kmip_attributes_free(attributes);
```

That form reaches every attribute and every field; the shortcut only
saves the lines every key needs.

**Activate.** A new key is *Pre-Active*; from *Active* on it can be used.

```c
kmip_activate_request request = KMIP_ACTIVATE_REQUEST_INIT;
request.unique_identifier.text = key;
kmip_activate_response activated = KMIP_ACTIVATE_RESPONSE_INIT;
kmip_status status = kmip_activate(client, &request, &activated, &error);
kmip_response_free(&activated);
```

**Rotate.** *Re-key* makes a new key with the same attributes that
replaces this one. The server links the two, so the old one can still
decrypt old data.

```c
kmip_re_key_request request = KMIP_RE_KEY_REQUEST_INIT;
request.unique_identifier.text = key;
kmip_re_key_response replaced = KMIP_RE_KEY_RESPONSE_INIT;
if (kmip_re_key(client, &request, &replaced, &error) == KMIP_STATUS_OK) {
    printf("%s is replaced by %s\n", key, replaced.unique_identifier.text);
}
kmip_response_free(&replaced);
```

Eviden KMS (formerly Cosmian KMS) 5.30.0 then refuses a *Get* of the old key, Deactivated by the
Re-key: *Permission Denied*, `DENIED`. It is the server's policy, not the
client's identity; *Export* (`kmip_export`) gives the key
([D17](../interop/cosmian-kms-5.31.0.md#d17-get-of-a-deactivated-key-is-denied)).

**Retire.** KMIP destroys an object only in the Pre-Active or Deactivated
state (KMIP 2.1 §6.1.15), and a Compromised one becomes Destroyed
Compromised (the state model, §4.57). So an Active key is revoked first,
and revoking says why. The library does not check the state; the server
does, and a server may not enforce the rule. Eviden KMS 5.30.0:

- enforces it: it refuses with *Wrong Key Lifecycle State*
  ([verification](../interop/README.md));
- refuses to revoke a key that is still Pre-Active, unless the reason is a
  compromise: the only *Revoke* the state model has for that state;
- leaves the old key Deactivated after a *Re-key*
  ([what was tested](../interop.md#servers-tested)), so it is destroyed
  without revoking it. KMIP itself says nothing that changes the state of
  the old key (KMIP 2.1 §6.1.46).

The *Revocation Reason* is an
[item](messages.md#items-any-structure-of-kmip) that
`kmip_item_revocation_reason` makes from its code and message
([structures from named fields](messages.md#structures-from-named-fields)).

**In KMIP 3.0, *Revoke* always makes the object Compromised**, whatever the
reason (§6.1.51). To end the use of a key that is not compromised there is
*Deactivate* (`kmip_deactivate`), which 2.0 and 2.1 do not have. `kmip_retire`
sends the one that is due in the version of the connection.

`kmip_retire` does the right thing for each state: it reads the object's
*State* (*Get Attributes*), revokes the object only if it is Active, and
then destroys it. It is a convenience of this library over those standard
operations, not an operation of KMIP: three requests, each in a message
of its own (two if `state` gives the state the program knows,
`KMIP_STATE_*`; 0 reads it). The first that fails ends the call with its
error. Rust's `client.retire(id, reason)`.

```c
kmip_item *reason = kmip_item_revocation_reason(
    KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION, "the contract ended");

kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
kmip_status status = kmip_retire(client, &(kmip_id){.text = key}, reason, 0, &destroyed, &error);
kmip_response_free(&destroyed);
kmip_item_free(reason);
```

The same with the two operations it is made of, for a key known to be
Active:

```c
kmip_item *reason = kmip_item_revocation_reason(
    KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION, "the contract ended");

kmip_revoke_request revoke = KMIP_REVOKE_REQUEST_INIT;
revoke.unique_identifier.text = key;
revoke.revocation_reason = reason;
kmip_revoke_response revoked = KMIP_REVOKE_RESPONSE_INIT;
kmip_status status = kmip_revoke(client, &revoke, &revoked, &error);
kmip_response_free(&revoked);
kmip_item_free(reason);

if (status == KMIP_STATUS_OK) {
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier.text = key;
    kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
    status = kmip_destroy(client, &destroy, &destroyed, &error);
    kmip_response_free(&destroyed);
}
```

With `KMIP_REVOCATION_REASON_CODE_KEY_COMPROMISE` the key becomes
*Compromised* instead of *Deactivated*, and `compromise_occurrence_date`
of the request says since when.

## A key pair

A key pair is two objects. Each gets its own usage mask; what both share
goes in the common attributes. `kmip_create_key_pair_request_set_algorithm`
puts the algorithm and the length in the common attributes, as Rust's
`client.create_key_pair(algorithm, length)` does. The whole program is
[`sign.c`](../../crates/kmipkit-ffi/examples/sign.c).

```c
kmip_attributes *common = kmip_attributes_new();
kmip_attributes *for_private = kmip_attributes_new();
kmip_attributes *for_public = kmip_attributes_new();
kmip_create_key_pair_request request = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
kmip_status status = kmip_create_key_pair_request_set_algorithm(
    &request, common, KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, &error);
kmip_attributes_add_usage(for_private, KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN);
kmip_attributes_add_usage(for_public, KMIP_CRYPTOGRAPHIC_USAGE_MASK_VERIFY);

request.private_key_attributes = for_private;
request.public_key_attributes = for_public;
kmip_create_key_pair_response pair = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
if (status == KMIP_STATUS_OK &&
    kmip_create_key_pair(client, &request, &pair, &error) == KMIP_STATUS_OK) {
    printf("private %s, public %s\n", pair.private_key_unique_identifier.text,
           pair.public_key_unique_identifier.text);
}
kmip_response_free(&pair);
kmip_attributes_free(common);
kmip_attributes_free(for_private);
kmip_attributes_free(for_public);
```

Other kinds of key are the same functions with other arguments. An
elliptic curve pair names its curve in *Cryptographic Domain Parameters*,
an attribute of both keys; a symmetric key of another algorithm is
`kmip_create_request_set_symmetric_key` (Rust's
`create_symmetric_key(algorithm, length)`):

```c
/* An elliptic curve pair: the curve is an attribute of both keys. */
kmip_attributes *common = kmip_attributes_new();
kmip_create_key_pair_request pair = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
kmip_status status = kmip_create_key_pair_request_set_algorithm(
    &pair, common, KMIP_CRYPTOGRAPHIC_ALGORITHM_EC, 256, &error);
kmip_attributes_add_item(common, /* the list takes the item */
                         kmip_item_cryptographic_domain_parameters(
                             KMIP_RECOMMENDED_CURVE_P_256, 0));

/* An HMAC key: any symmetric algorithm. */
kmip_attributes *for_mac = kmip_attributes_new();
kmip_create_request hmac = KMIP_CREATE_REQUEST_INIT;
if (status == KMIP_STATUS_OK) {
    status = kmip_create_request_set_symmetric_key(
        &hmac, for_mac, KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA256, 256, &error);
}
kmip_attributes_add_usage(for_mac, KMIP_CRYPTOGRAPHIC_USAGE_MASK_MAC_GENERATE |
                                       KMIP_CRYPTOGRAPHIC_USAGE_MASK_MAC_VERIFY);
/* ...sent with kmip_create_key_pair and kmip_create, as above. */
kmip_attributes_free(common);
kmip_attributes_free(for_mac);
```

Anything else is `object_type` of a `kmip_create_request` and every
attribute by its tag (`kmip_attributes_add_*`), as in the request written
field by field above. *Re-key Key Pair*, *Derive Key*, *Create Split Key*
and *Join Split Key* have the same shape
([the other operations](#the-other-operations-on-objects)).

## Keys made for one thing

One call makes a key, or a pair, of one kind, with the usage that its purpose
needs and nothing else: a key that encrypts does not wrap, and the public key
of a pair that signs only verifies. The purpose is `KMIP_KEY_PURPOSE_ENCRYPT`,
`KMIP_KEY_PURPOSE_WRAP`, `KMIP_KEY_PURPOSE_SIGN` or
`KMIP_KEY_PURPOSE_KEY_AGREEMENT`.

```c
kmip_attributes *attributes = kmip_attributes_new();
kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
if (kmip_create_request_set_aes_key_for(&create, attributes, 256, KMIP_KEY_PURPOSE_ENCRYPT,
                                        &error) == KMIP_STATUS_OK) {
    kmip_attributes_add_name(attributes, "payments", 0);
    kmip_attributes_add_active(attributes);
    kmip_create(client, &create, &created, &error);
}
kmip_response_free(&created);
kmip_attributes_free(attributes);

/* A pair has three lists: of both keys, of the private one and of the public one. */
kmip_attributes *both = kmip_attributes_new();
kmip_attributes *own = kmip_attributes_new();
kmip_attributes *open = kmip_attributes_new();
kmip_create_key_pair_request pair = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
kmip_create_key_pair_response signer = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
if (kmip_create_key_pair_request_set_ec(&pair, both, own, open, KMIP_RECOMMENDED_CURVE_P_256,
                                        KMIP_KEY_PURPOSE_SIGN, &error) == KMIP_STATUS_OK) {
    kmip_attributes_add_active(both);
    kmip_create_key_pair(client, &pair, &signer, &error);
}
kmip_response_free(&signer);
kmip_attributes_free(both);
kmip_attributes_free(own);
kmip_attributes_free(open);
```

| | |
|---|---|
| `kmip_create_request_set_aes_key_for(...)` | An AES key of 128, 192 or 256 bits, to encrypt or to wrap |
| `kmip_create_request_set_hmac_key(...)` | A key of 112 bits or more, to make and verify HMAC codes |
| `kmip_create_key_pair_request_set_rsa(...)` | An RSA pair of 2048 bits or more, to sign, to encrypt or to wrap |
| `kmip_create_key_pair_request_set_ec(...)` | A pair of a curve of 224 bits or more, with its length, to sign or to agree on a secret |
| `kmip_create_key_pair_request_set_algorithm_of(...)` | A pair of an algorithm whose name says all: Ed25519, Ed448, ML-DSA and SLH-DSA, to sign; X25519 and X448, to agree on a secret; ML-KEM and its hybrids, to encapsulate one |

X25519, X448, ML-DSA, SLH-DSA, ML-KEM and its hybrids need KMIP 3.0. In 2.0
and 2.1 a pair of Curve25519 is a `kmip_create_key_pair_request` of *ECDH* and
256 bits, with the *Recommended Curve* CURVE25519 in the *Cryptographic Domain
Parameters*.

`kmip_attributes_add_usage` after it replaces the usage that is in the list.

What is not of the table is `KMIP_STATUS_INVALID_REQUEST`, and nothing is sent:
an RSA pair of 1024 bits, an AES key to sign, a curve whose name does not say
its length. `kmip_create_request_set_symmetric_key` and
`kmip_create_key_pair_request_set_algorithm` make any other key, with the usage
that the program says.

`kmip_attributes_add_active` makes the new object *Active*, ready to use, in
the same request, so that no program finds it half made; it is of *Create*,
*Create Key Pair* and *Register*. It is an *Activation Date* that has passed,
one hour ago (KMIP 2.1 §4.57). **The answer does not have the state.** If a
server does not take the date as one that has passed, because its clock is
more than an hour behind for example, the object is there and is *Pre-Active*,
and using it fails with *Wrong Key Lifecycle State*. `kmip_get_attributes`
with `kmip_item_attribute_reference(KMIP_TAG_STATE)` says its state, and
`kmip_activate` activates it. A server may refuse the date instead, with
*Invalid Field*, as PyKMIP 0.11.0 does: nothing is made then, and the program
asks again without `kmip_attributes_add_active` and sends an *Activate*.

- **X25519, X448 and the curves for a secret** have *Key Agreement* and *Derive
  Key*, the operation of KMIP that agrees on it.
- **ML-KEM and its hybrids** have *Key Agreement* in both keys: KMIP has no
  usage for encapsulating. They go without a length, as ML-DSA and SLH-DSA do.

## Attributes

How a list of attributes is built and read is in
[how KMIP looks in C](messages.md#attributes). These are the operations
that use them.

**Read.** Ask for the attributes wanted, by tag; without any, the server
returns all of them. An *Attribute Reference* is an item: an Enumeration
whose value is the tag of the attribute, which
`kmip_item_attribute_reference` makes (Rust's `.attribute(Tag::State)`).

```c
kmip_item *state = kmip_item_attribute_reference(KMIP_TAG_STATE);
kmip_item *length = kmip_item_attribute_reference(KMIP_TAG_CRYPTOGRAPHIC_LENGTH);
const kmip_item *const wanted[] = {state, length};

kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
request.unique_identifier.text = key;
request.attribute_references.items = wanted;
request.attribute_references.count = 2;
kmip_get_attributes_response read = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
if (kmip_get_attributes(client, &request, &read, &error) == KMIP_STATUS_OK) {
    uint32_t value = 0;
    int32_t bits = 0;
    if (kmip_item_get_enumeration(kmip_attributes_get(read.attributes, KMIP_TAG_STATE), &value)) {
        const char *shown = kmip_value_name(KMIP_TAG_STATE, value); /* null: a vendor's own */
        printf("state: %s\n", shown != NULL ? shown : "?");
    }
    if (kmip_item_get_integer(
            kmip_attributes_get(read.attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH), &bits)) {
        printf("%d bits\n", (int)bits);
    }
}
kmip_response_free(&read);
kmip_item_free(state);
kmip_item_free(length);
```

`kmip_get_attribute_list` returns only which attributes the object has,
as *Attribute References*.

**Links.** A link to another object is a *Link* attribute in KMIP 2.0 and
2.1, with a *Link Type*; KMIP 3.0 has an attribute for each kind of link
instead (*Replacement Object Link*...). `kmip_link_tag(link_type, version)`
is the tag the link is in a version: what to ask for and to look for.
`kmip_item_link` makes the attribute of a link for a version, and
`kmip_item_link_type` and `kmip_item_copy_linked_object` read one in
either form:

```c
uint32_t version = kmip_client_version(client);
uint32_t tag = kmip_link_tag(KMIP_LINK_TYPE_REPLACEMENT_OBJECT_LINK, version);
kmip_item *reference = kmip_item_attribute_reference(tag);
const kmip_item *const references[] = {reference};
kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
request.unique_identifier.text = key;
request.attribute_references.items = references;
request.attribute_references.count = 1;
kmip_get_attributes_response read = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
if (kmip_get_attributes(client, &request, &read, &error) == KMIP_STATUS_OK) {
    /* In 2.x every link is a Link: keep those of the type wanted. */
    for (size_t i = 0; i < kmip_attributes_count(read.attributes); i++) {
        const kmip_item *link = kmip_attributes_at(read.attributes, i);
        if (kmip_item_link_type(link) == KMIP_LINK_TYPE_REPLACEMENT_OBJECT_LINK) {
            char *replacement = kmip_item_copy_linked_object(link);
            printf("replaced by %s\n", replacement != NULL ? replacement : "?");
            kmip_string_free(replacement);
        }
    }
}
kmip_response_free(&read);
kmip_item_free(reference);
```

To add a link, `kmip_attributes_add_item(attributes, kmip_item_link(type,
id, version))`.

In KMIP 3.0 a link may say the *Name* of the object instead of its identifier:
`kmip_item_link_to` takes a `kmip_id` (`{.text = "new-key", .kind = KMIP_ID_NAME}`),
and `kmip_item_copy_linked_id` gives one, with its kind. From 1.6.0 on.

**Change.** Each of these takes the attribute as one item:

| Operation | Function | Fields |
|---|---|---|
| *Add Attribute*: one more value | `kmip_add_attribute` | `new_attribute` |
| *Set Attribute*: the one value of an attribute, whether or not it had one | `kmip_set_attribute` | `new_attribute` |
| *Modify Attribute*: change one value of an attribute that has several | `kmip_modify_attribute` | `current_attribute` (which value), `new_attribute` |
| *Delete Attribute* | `kmip_delete_attribute` | `current_attribute` (that value), or `attribute_reference` (every value) |
| *Adjust Attribute*: change a number or a mask relative to what it is | `kmip_adjust_attribute` | See the header |

```c
kmip_item *group = kmip_item_text(KMIP_TAG_OBJECT_GROUP, "payments");
kmip_add_attribute_request request = KMIP_ADD_ATTRIBUTE_REQUEST_INIT;
request.unique_identifier.text = key;
request.new_attribute = group;
kmip_add_attribute_response added = KMIP_ADD_ATTRIBUTE_RESPONSE_INIT;
kmip_status status = kmip_add_attribute(client, &request, &added, &error);
kmip_response_free(&added);
kmip_item_free(group);
```

A *Name* is not a plain text: `kmip_item_name("payments-old")` makes the
item, a structure of `KMIP_TAG_NAME_VALUE` and `KMIP_TAG_NAME_TYPE` in
KMIP 2.x and a Text String in 3.0, sent in the form of the connection's
version. A *Rotate Name* has the same two forms: an item of either one
is sent in the form of the connection's version (from 1.4.0 on; before,
it had to be written in that form). *Delete Attribute* of every value of an
attribute takes `kmip_item_attribute_reference(tag)` as its
`attribute_reference`.

## Finding objects: Locate

A program usually keeps the name of a key, not the identifier the server
chose. *Locate* takes the attributes the objects wanted have, and returns
their identifiers.

```c
kmip_attributes *wanted = kmip_attributes_new();
/* An attribute that is not added is not looked for: Locate would find more objects. */
bool built =
    kmip_attributes_add_name(wanted, "payments-2027", KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
built &= kmip_attributes_add_enumeration(wanted, KMIP_TAG_OBJECT_TYPE,
                                         KMIP_OBJECT_TYPE_SYMMETRIC_KEY);

kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
request.attributes = wanted;
kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
if (built && kmip_locate(client, &request, &found, &error) == KMIP_STATUS_OK) {
    for (size_t i = 0; i < found.unique_identifiers.count; i++) {
        printf("%s\n", found.unique_identifiers.items[i].text);
    }
}
kmip_response_free(&found);
kmip_attributes_free(wanted);
```

No object found is not an error: the list is empty. `maximum_items` and
`offset_items` page through many results
([an optional number is a pointer](messages.md#the-fields)).

A server may ignore an attribute it does not search by, and then *Locate*
finds more objects than were asked for, not fewer (the three
[servers tested](../interop.md#servers-tested) do): check what was found
before destroying it.

## Importing and exporting keys

The whole program for this section is
[`wrap_export.c`](../../crates/kmipkit-ffi/examples/wrap_export.c).

**Out, in the clear.** *Get* returns the object as an item: a *Symmetric
Key* with a *Key Block* inside. `kmip_object_key_bytes` gives the bytes of
the key in any format whose *Key Material* is bytes (Raw, PKCS #8, X.509,
PKCS #1...), the one the server sent. A server lets a key out
like this only if it is extractable and not sensitive; many keys should
never be let out.

```c
kmip_get_request request = KMIP_GET_REQUEST_INIT;
request.unique_identifier.text = key;
kmip_get_response got = KMIP_GET_RESPONSE_INIT;
kmip_buffer bytes = KMIP_BUFFER_INIT;
if (kmip_get(client, &request, &got, &error) == KMIP_STATUS_OK &&
    kmip_object_key_bytes(got.object, kmip_client_version(client), &bytes, &error) ==
        KMIP_STATUS_OK) {
    printf("%zu bytes of key\n", bytes.len);
}
kmip_buffer_free(&bytes);   /* erased, then freed: as soon as the key is not needed */
kmip_response_free(&got);   /* the copy in the response is erased too */
```

`key_format_type` of the request asks for a format
(`KMIP_KEY_FORMAT_TYPE_RAW`, `KMIP_KEY_FORMAT_TYPE_PKCS_8`...).
`kmip_export` takes the same fields and also returns the attributes of the
object.

**Out, wrapped.** The key leaves the server encrypted with another key of
the server. How is said in a *Key Wrapping Specification*, built as an
item:

```c
kmip_cryptographic_parameters key_wrap = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
key_wrap.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_NISTKEYWRAP;
kmip_key_information information = KMIP_KEY_INFORMATION_INIT;
information.unique_identifier.text = wrapping_key;
information.cryptographic_parameters = &key_wrap;
kmip_key_wrapping_specification how = KMIP_KEY_WRAPPING_SPECIFICATION_INIT;
how.wrapping_method = KMIP_WRAPPING_METHOD_ENCRYPT;
how.encryption_key_information = &information;
kmip_item *wrapping = NULL;
kmip_status status = kmip_key_wrapping_specification_to_item(&how, &wrapping, &error);

kmip_get_request request = KMIP_GET_REQUEST_INIT;
request.unique_identifier.text = key;
request.key_wrapping_specification = wrapping;
kmip_get_response wrapped = KMIP_GET_RESPONSE_INIT;
if (status == KMIP_STATUS_OK) {
    status = kmip_get(client, &request, &wrapped, &error);
}
kmip_symmetric_key got = KMIP_SYMMETRIC_KEY_INIT;
if (status == KMIP_STATUS_OK &&
    kmip_symmetric_key_from_item(wrapped.object, &got, &error) == KMIP_STATUS_OK) {
    printf("the key, wrapped: %zu bytes\n", got.key_block->wrapped_key_value.len);
}
kmip_symmetric_key_free(&got);
kmip_response_free(&wrapped);
kmip_item_free(wrapping);
```

The wrapping key needs `KMIP_CRYPTOGRAPHIC_USAGE_MASK_WRAP_KEY`, and must be active. Its own
*Cryptographic Parameters* have to be those that the request says, or the server refuses (KMIP
2.1, *Key Wrapping Specification*): make it with them, as
[`wrap_export.c`](../../crates/kmipkit-ffi/examples/wrap_export.c) does.

`kmip_object_key_bytes` fails, with `KMIP_STATUS_INVALID_ARGUMENT`, on an
object that has no key in bytes, and its message says why and its hint
what to read instead: a wrapped key (its bytes are not the key), a key in
a transparent format (its *Key Material* is a structure of fields: ask
*Get* for Raw or PKCS #8), and a Certificate, a Certificate Request or an
Opaque Object, which hold no key: their bytes are their *Certificate
Value*, *Certificate Request Value* or *Opaque Data Value*
(`kmip_item_get_bytes(kmip_item_child(object, KMIP_TAG_CERTIFICATE_VALUE))`).

**In.** *Register* stores an object the program has. The object is an
item, built the way *Get* returns it: a *Key Block* around the bytes, and
the object around the block
([structures from named fields](messages.md#structures-from-named-fields);
`kmip_item_private_key`, `kmip_item_public_key`, `kmip_item_secret_data`
and `kmip_item_certificate` make the other objects):

```c
static const uint8_t material[32] = {0}; /* the key, from wherever the program has it */

kmip_item *block = kmip_item_key_block(KMIP_KEY_FORMAT_TYPE_RAW, material, sizeof material,
                                       KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 256);
kmip_item *object = kmip_item_symmetric_key(block);   /* takes the block */
bool built = object != NULL;

kmip_attributes *attributes = kmip_attributes_new();
kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                          KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);

/* The object type is the object's (kmip_item_object_type), as in Rust's register(object). */
kmip_register_request request = KMIP_REGISTER_REQUEST_INIT;
built = built && kmip_register_request_set_object(&request, attributes, object, &error) ==
                     KMIP_STATUS_OK;
kmip_register_response registered = KMIP_REGISTER_RESPONSE_INIT;
if (built && kmip_register(client, &request, &registered, &error) == KMIP_STATUS_OK) {
    printf("registered %s\n", registered.unique_identifier.text);
}
kmip_response_free(&registered);
kmip_attributes_free(attributes);
kmip_item_free(object);     /* the item erases the key material it holds */
```

`kmip_import` is its counterpart for an object that keeps the identifier
and attributes it had in another server.

## Keys and certificates of a file

One call registers a key or a certificate as a file has it, in PEM or in DER,
with the attributes that KMIP requires of a *Register*, and one more writes in
PEM or DER what a server gives.

```c
const uint8_t *file = NULL; /* the bytes of signer.pem, which the program read */
size_t file_len = 0;
kmip_attributes *list = kmip_attributes_new();
kmip_item *stored = NULL;
kmip_register_request request_of_file = KMIP_REGISTER_REQUEST_INIT;
kmip_register_response answer = KMIP_REGISTER_RESPONSE_INIT;
if (kmip_register_request_set_private_key(&request_of_file, list, &stored, file, file_len,
                                          KMIP_CRYPTOGRAPHIC_USAGE_MASK_SIGN, NULL,
                                          &error) == KMIP_STATUS_OK) {
    kmip_attributes_add_name(list, "signer", 0);
    kmip_attributes_add_active(list);
    kmip_register(client, &request_of_file, &answer, &error);
}
kmip_response_free(&answer);
kmip_item_free(stored);
kmip_attributes_free(list);

kmip_get_response got = KMIP_GET_RESPONSE_INIT; /* the answer of kmip_get */
kmip_buffer pem = KMIP_BUFFER_INIT;
if (kmip_item_to_pem(got.object, &pem, &error) == KMIP_STATUS_OK) {
    fwrite(pem.data, 1, pem.len, stdout);
}
kmip_buffer_free(&pem);
```

| | |
|---|---|
| `kmip_register_request_set_symmetric_key(...)` | The bytes of a key of AES, Triple DES, Camellia, ARIA, SM4, ChaCha20, ChaCha20-Poly1305 or HMAC, whose length they are: 192 bits for the 24 bytes of a Triple DES key. One of 168 bits is registered as an object, whose *Key Block* says it |
| `kmip_register_request_set_private_key(...)` | A private key: PKCS#8, encrypted or not, PKCS#1 or SEC 1 |
| `kmip_register_request_set_public_key(...)` | A public key: a SubjectPublicKeyInfo, or an RSA one of PKCS#1 |
| `kmip_register_request_set_certificate(...)` | An X.509 certificate, whose key is for the usage given |
| `kmip_item_to_der`, `kmip_item_to_pem` | What a server gave: an X.509 certificate, a PKCS#10 request, a public key as a SubjectPublicKeyInfo or a private one in PKCS#8, not encrypted. A private key is read in PKCS#8, PKCS#1, *ECPrivateKey* or *Transparent EC Private Key* |

What cannot be read is `KMIP_STATUS_CONFIGURATION`, a missing usage
`KMIP_STATUS_INVALID_REQUEST`, and nothing is sent. No error says what the
file has.

`object` receives the key or the certificate, which the program frees with
`kmip_item_free` after the request is sent. With a null `request` only the
object and the list are filled.

- **The usage** is always said, because KMIP requires it and a server may not
  change it later: *Sign* for a key that signs, *Verify* for its public key
  and its certificate.
- **An encrypted key** needs its passphrase, which is null for one that is
  not. Without it, or with an empty one, the call fails: nothing is asked for
  on the terminal. The key is sent without that encryption, inside TLS.
- **The algorithm** is read in the key: RSA, elliptic curves (*EC*), DSA, DH,
  Ed25519, Ed448 and, in KMIP 3.0, X25519, X448 and ML-DSA. One that is not
  known is refused, and never sent as another.
- **One of each.** A PEM with two keys, or with a chain of certificates, is
  refused: each is registered on its own. A certificate goes with its
  *Certificate Type* and *Certificate Length*, and the algorithm and the
  length of its key. A server that refuses one of them takes the certificate
  as an object.
- **Anything else** is an object: `kmip_register_request_set_object` takes a
  *Secret Data*, an *Opaque Object*, a key wrapped by another or one of
  another algorithm. The key and the certificate of a PKCS#12 file are taken
  out of it first (`openssl pkcs12 -in FILE -nodes`), and a certificate
  request goes to *Certify*.
- **A private key that comes in another format**, RSA or DSA as numbers for
  example, has no DER here: `key_format_type` `KMIP_KEY_FORMAT_TYPE_PKCS_8` of
  the *Get* asks for one that has.

## A secret for the program's settings

A password or a token that lives in the KMS, read when the program starts:
the configuration has its name (`name=database-password`) or its Unique
Identifier. The rules it follows, and how to change a secret, are in
[secrets in a program's configuration](../config-secrets.md). It takes a
*Secret Data*, and no other object of that page, and it accepts one whose
*State* the KMS does not give. Copy this file:

<!-- c-example: crates/kmipkit-ffi/examples/config_secret.h -->
```c
/*
 * A setting of a program that comes from the KMS: the configuration has the
 * name of the secret (name=database-password) and the program reads its value
 * once, when it starts.
 *
 * Copy this file. config_secret.c uses it, and docs/config-secrets.md says what
 * to look after.
 */

#ifndef CONFIG_SECRET_H
#define CONFIG_SECRET_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kmipkit.h"

/* Clears a secret, and frees it. Null is accepted. */
static inline void config_secret_free(char *secret)
{
    /* volatile: the compiler may not leave out writing what nobody reads again. */
    for (volatile char *at = secret; at != NULL && *at != '\0'; at++) {
        *at = '\0';
    }
    free(secret);
}

/*
 * The text of the secret that `reference` names: name=NAME, or a Unique
 * Identifier. It is for the caller to free with config_secret_free. Null, with
 * the reason in `why`, if there is not exactly one, if it was revoked, if its
 * state cannot be read, if it is empty or if it is not text; no reason has the
 * value. The program must not start without it.
 */
static inline char *config_secret(kmip_client *client, const char *reference, char *why,
                                  size_t why_size)
{
    const char *problem = NULL;
    char counted[64];
    kmip_error *error = NULL;
    kmip_status status = KMIP_STATUS_OK;
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    kmip_get_attributes_response read = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    kmip_buffer value = KMIP_BUFFER_INIT;
    kmip_item *state = kmip_item_enumeration(KMIP_TAG_ATTRIBUTE_REFERENCE, KMIP_TAG_STATE);
    char *secret = NULL;

    kmip_id id = {.text = reference};
    if (strncmp(reference, "name=", 5) == 0) {
        kmip_attributes *named = kmip_attributes_new();
        kmip_attributes_add_name(named, reference + 5, 0);
        kmip_locate_request locate = KMIP_LOCATE_REQUEST_INIT;
        locate.attributes = named;
        status = kmip_locate(client, &locate, &found, &error);
        kmip_attributes_free(named);
        size_t count = found.unique_identifiers.count;
        /* A server may give the first alone, and say how many there are. */
        if (count == 1 && found.located_items != NULL && *found.located_items > 1) {
            count = (size_t)*found.located_items;
        }
        if (status == KMIP_STATUS_OK && count != 1) {
            snprintf(counted, sizeof counted, "the KMS has %zu objects with that name", count);
            problem = counted;
        } else if (status == KMIP_STATUS_OK) {
            id = found.unique_identifiers.items[0];
        }
    }
    if (status == KMIP_STATUS_OK && problem == NULL) {
        const kmip_item *wanted[] = {state};
        kmip_get_attributes_request ask = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
        ask.unique_identifier = id;
        ask.attribute_references.items = wanted;
        ask.attribute_references.count = 1;
        status = kmip_get_attributes(client, &ask, &read, &error);
    }
    if (status == KMIP_STATUS_OK && problem == NULL) {
        /* Set apart, and not an error, with KMIP_UNREADABLE_ATTRIBUTES_KEEP or a
         * profile that has it. */
        for (size_t i = 0; i < read.unread_attributes.count; i++) {
            if (kmip_item_tag(read.unread_attributes.items[i]) == KMIP_TAG_STATE) {
                problem = "its state cannot be read";
            }
        }
        for (size_t i = 0; i < kmip_attributes_count(read.attributes); i++) {
            const kmip_item *attribute = kmip_attributes_at(read.attributes, i);
            uint32_t is = 0;
            if (kmip_item_tag(attribute) == KMIP_TAG_STATE &&
                kmip_item_get_enumeration(attribute, &is) && is != KMIP_STATE_PRE_ACTIVE &&
                is != KMIP_STATE_ACTIVE) {
                problem = "it was revoked or destroyed";
            }
        }
    }
    if (status == KMIP_STATUS_OK && problem == NULL) {
        kmip_get_request get = KMIP_GET_REQUEST_INIT;
        get.unique_identifier = id;
        status = kmip_get(client, &get, &got, &error);
    }
    if (status == KMIP_STATUS_OK && problem == NULL) {
        if (got.object_type != KMIP_OBJECT_TYPE_SECRET_DATA) {
            problem = "it is not a Secret Data";
        } else {
            status = kmip_object_key_bytes(got.object, kmip_client_version(client), &value, &error);
        }
    }
    if (status == KMIP_STATUS_OK && problem == NULL) {
        secret = calloc(value.len + 1, 1);
        if (secret == NULL) {
            problem = "there is no memory";
        } else if (value.len == 0) {
            problem = "it is empty";
        } else {
            memcpy(secret, value.data, value.len);
            kmip_item *text = kmip_item_text(KMIP_TAG_COMMENT, secret); /* it takes UTF-8 only */
            if (text == NULL || memchr(value.data, '\0', value.len) != NULL) {
                problem = "it is not text in UTF-8";
            }
            kmip_item_free(text);
        }
    }

    if (status != KMIP_STATUS_OK) {
        problem = kmip_error_message(error);
    }
    if (status != KMIP_STATUS_OK || problem != NULL) {
        snprintf(why, why_size, "%s: %s", reference, problem != NULL ? problem : "no details");
        config_secret_free(secret);
        secret = NULL;
    }
    /* The library clears what it frees. */
    kmip_buffer_free(&value);
    kmip_response_free(&got);
    kmip_response_free(&read);
    kmip_response_free(&found);
    kmip_item_free(state);
    kmip_error_free(error);
    return secret;
}

#endif /* CONFIG_SECRET_H */
```

If the secret cannot be read the function gives null, and the program should end
there: do not go on with an empty password. `config_secret_free` clears the text
before it frees it: call it as soon as the program has used the secret. For a
new value, restart the program.
[`config_secret.c`](../../crates/kmipkit-ffi/examples/config_secret.c) uses it.

## Certificates

The whole program is
[`certificate.c`](../../crates/kmipkit-ffi/examples/certificate.c).
*Certify* has the server issue an X.509 certificate for a public key it
holds. The request names no authority, and KMIP leaves to the server which
one signs then. Eviden KMS 5.30.0 signs with the private key of the same
pair (self-signed), which is why that key was made with *Certificate Sign*.

```c
kmip_attributes *subject = kmip_attributes_new();
kmip_attributes_add_enumeration(subject, KMIP_TAG_CERTIFICATE_TYPE, KMIP_CERTIFICATE_TYPE_X_509);
kmip_attributes_add_text(subject, KMIP_TAG_CERTIFICATE_SUBJECT_CN, "www.example.com");
kmip_attributes_add_text(subject, KMIP_TAG_CERTIFICATE_SUBJECT_O, "Example");

kmip_certify_request certify = KMIP_CERTIFY_REQUEST_INIT;
certify.unique_identifier.text = public_key;
certify.attributes = subject;
kmip_certify_response certified = KMIP_CERTIFY_RESPONSE_INIT;
kmip_status status = kmip_certify(client, &certify, &certified, &error);
kmip_attributes_free(subject);

if (status == KMIP_STATUS_OK) {
    /* A certificate is a managed object like a key: Get returns it, in DER. */
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier = certified.unique_identifier;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    if (kmip_get(client, &get, &got, &error) == KMIP_STATUS_OK &&
        got.object_type == KMIP_OBJECT_TYPE_CERTIFICATE) {
        kmip_bytes der =
            kmip_item_get_bytes(kmip_item_child(got.object, KMIP_TAG_CERTIFICATE_VALUE));
        printf("%zu bytes of DER\n", der.len);
    }
    kmip_response_free(&got);
}
kmip_response_free(&certified);
```

How the subject is said changed between KMIP versions, and servers differ:
Eviden KMS 5.30.0 reads it only from a structure of its own,
which the example sends when told the server is that product
([vendors](vendors.md)).

A certificate the program already has is stored with *Register*: the
object is `kmip_item_certificate(KMIP_CERTIFICATE_TYPE_X_509, der, len)`,
and `kmip_register_request_set_object` sets `object_type` to
`KMIP_OBJECT_TYPE_CERTIFICATE` from it.

## The other operations on objects

Each is a function with its two structures, used the same way; the
[list of operations](operations.md) has them all, and the header says
what each field is.

| To | Function |
|---|---|
| Make a key from another key or a secret | `kmip_derive_key` |
| Replace a key pair, or a certificate | `kmip_re_key_key_pair`, `kmip_re_certify` |
| Split a key into parts, and join them | `kmip_create_split_key`, `kmip_join_split_key` |
| Move an object to and from the server's archive | `kmip_archive`, `kmip_recover` |
| Ask whether an object may be used, or for how long | `kmip_check`, `kmip_obtain_lease`, `kmip_get_usage_allocation` |
| Validate a chain of certificates | `kmip_validate` |
| *Deactivate* and *Obliterate*, which KMIP 3.0 adds | `kmip_deactivate`, `kmip_obliterate` |
