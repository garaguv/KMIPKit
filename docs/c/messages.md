# How KMIP looks in C

Part of the [C guide](../c-abi.md). A KMIP operation has a request and a
response, each a list of fields that the specification names. In C each is
a structure with those fields; this page is how each kind of field is
written, and the three things that are not plain fields: attributes, items
and constants.

## A request and a response

```c
kmip_get_request request = KMIP_GET_REQUEST_INIT;   /* its size set, the rest zero */
request.unique_identifier.text = id;
request.key_format_type = KMIP_KEY_FORMAT_TYPE_RAW;

kmip_get_response response = KMIP_GET_RESPONSE_INIT;                   /* filled by the library */
if (kmip_get(client, &request, &response, &error) == KMIP_STATUS_OK) {
    printf("%s\n", kmip_value_name(KMIP_TAG_OBJECT_TYPE, response.object_type));
}
kmip_response_free(&response);
```

For every operation `x` of KMIP the header has `kmip_x_request`,
`KMIP_X_REQUEST_INIT`, `kmip_x_response` and the function `kmip_x`
([the list](operations.md)). The fields have the names the specification
gives them, in lower case with `_`: *Unique Identifier* is
`unique_identifier`, *Key Format Type* is `key_format_type`.

| | Request | Response |
|---|---|---|
| Starts as | Its `_INIT` macro: the first field, `size`, is `sizeof` the structure, and the rest is zero. | Its `_INIT` macro too (`KMIP_GET_RESPONSE_INIT`): the same `size`, and the rest zero. The library writes only the fields that fit in `size`. |
| Filled by | The program. | The library, when the call succeeds. |
| Owns | Nothing: it points to what the program has. | Everything its fields point to, through its second field, `owner`. |
| Freed with | Nothing. | `kmip_response_free`. |

A request or a response that did not start from its `_INIT` macro is
refused (`KMIP_STATUS_INVALID_ARGUMENT`: `the size field of the structure
is not set`). The size is how the library tells which version of the header the
program was compiled against ([stability](stability.md)).

## The fields

In an optional field, zero or null means "not given": the field is absent.

| In the specification | In C | Absent when |
|---|---|---|
| *Unique Identifier* | `kmip_id` | `.text` is null (and `.kind` is 0) |
| Text String | `const char *`, UTF-8, ending in a zero byte | null |
| Byte String | `kmip_bytes`: `.data` and `.len` | `.data` is null. Empty is not absent: a non-null pointer with `.len` 0. |
| Enumeration | `uint32_t`, a `KMIP_<ENUMERATION>_<VALUE>` | 0 |
| Integer, Long Integer, Interval, Date Time, Boolean, when required | `int32_t`, `int64_t`, `uint32_t`, `int64_t`, `bool` | never |
| The same, when optional | A pointer to one: `const int32_t *`, `const bool *`... | null |
| Bit mask, optional | `const uint32_t *` | null |
| Attributes | `const kmip_attributes *` | null |
| *Data* of a cryptographic operation | `kmip_data` | `.data` is null (and `.kind` is 0) |
| Any other structure; a managed object; one attribute | `const kmip_item *` | null |
| Several of something | A list: `.items` and `.count` | `.items` is null |

The header says of each field which of these it is, and for an
enumeration or an item, which: "Values of `ObjectType`" are the constants
`KMIP_OBJECT_TYPE_*`; "An item with tag `CryptographicParameters`" is a
`kmip_item` whose tag is `KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS`.

An optional number has no spare value to mean "absent", so it is a
pointer:

```c
int32_t most = 10;
kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
request.maximum_items = &most;     /* null: no Maximum Items in the request */

kmip_locate_response response = KMIP_LOCATE_RESPONSE_INIT;
if (kmip_locate(client, &request, &response, &error) == KMIP_STATUS_OK) {
    if (response.located_items != NULL) {      /* the server may not say */
        printf("%d in all\n", (int)*response.located_items);
    }
    for (size_t i = 0; i < response.unique_identifiers.count; i++) {
        printf("%s\n", response.unique_identifiers.items[i].text);
    }
}
kmip_response_free(&response);
```

Dates are seconds since 1970-01-01 UTC (`int64_t`); intervals are seconds
(`uint32_t`).

### Lists

Every list is a pointer and a count. In a request it points to an array
of the program; in a response, into the response. A list of the program
with a null pointer and a count that is not 0 is refused
(`KMIP_STATUS_INVALID_ARGUMENT`): from 1.4.0 on; before, it was read as an
empty list. So are bytes (`kmip_bytes`) with a null pointer and a length that is
not 0, from 1.6.0 on; before, they were read as not given.

| List | Of |
|---|---|
| `kmip_u32_list` | Enumeration values or masks (`uint32_t`) |
| `kmip_text_list` | Texts (`const char *`) |
| `kmip_bytes_list` | Byte strings (`kmip_bytes`) |
| `kmip_id_list` | Identifiers (`kmip_id`) |
| `kmip_item_list` | Items (`const kmip_item *`) |
| `kmip_vendor_list` | Products, in `kmip_options` only (`kmip_vendor`, each element starting with its `size`, the same in all) |

### Identifiers: `kmip_id`

An identifier is almost always the text a server returned, and then only
`.text` is set. The other forms the specification allows are the other
kinds:

| `.kind` | The identifier is | Uses | KMIP |
|---|---|---|---|
| `KMIP_ID_TEXT` (0) | The text a server gave. | `.text` | all |
| `KMIP_ID_PLACEHOLDER` | The object of an earlier operation of the same batch: a value of the *Unique Identifier* enumeration, almost always `KMIP_UNIQUE_IDENTIFIER_ID_PLACEHOLDER`. | `.number` | all |
| `KMIP_ID_INDEX` | The nth identifier of the batch, counting from 0; a negative number counts back. | `.number` | all |
| `KMIP_ID_REFERENCE` | A *Reference*. | `.text` | 3.0 |
| `KMIP_ID_NAME` | A *Name Reference*: the *Name* of the object. | `.text` | 3.0 |

A server of KMIP 3.0 may name its objects by a *Reference* in its answers, and take nothing
else back. So give the next call the whole `kmip_id` of the response, and
keep its `.kind` with its text, as `common_copy_id` of
[`common.h`](../../crates/kmipkit-ffi/examples/common.h) does.

```c
kmip_get_request request = KMIP_GET_REQUEST_INIT;
request.unique_identifier.kind = KMIP_ID_PLACEHOLDER;
request.unique_identifier.number = KMIP_UNIQUE_IDENTIFIER_ID_PLACEHOLDER;
```

An identifier left out (a `.text` that is null) is not refused in C, which
cannot tell it from one not wanted: the request is sent without it, and in a
batch the server takes the placeholder. The other languages refuse it in their
shortcuts, but for Python, Node.js and Go, which warn. An empty text is sent as
it is. Look at an identifier that comes from elsewhere before giving it, and say
the placeholder when it is what you mean.

A zero byte in a text of a response is given as U+FFFD; a `kmip_item` has the text
whole (`kmip_item_get_text`).

A `kmip_id` read from a response can be assigned to a request as it is
(`destroy.unique_identifier = created.unique_identifier`), as long as the
response lives until the call returns.

### Data: `kmip_data`

The *Data* of *Encrypt*, *Sign*, *MAC* and the like is bytes, and then
only `.data` and `.len` are set. In a batch it can instead be what an
earlier operation of the batch produced:

| `.kind` | The data is | Uses |
|---|---|---|
| `KMIP_DATA_BYTES` (0) | The bytes. | `.data`, `.len` |
| `KMIP_DATA_OUTPUT_OF` | The output of an earlier operation of the batch: a value of the *Data* enumeration (`KMIP_DATA_ENCRYPT`, `KMIP_DATA_HASH`...). | `.number` |
| `KMIP_DATA_INDEX` | The nth data of the batch, counting from 0; a negative number counts back. | `.number` |

The three kinds and the values of the *Data* enumeration all start with
`KMIP_DATA_`. The kinds go in `.kind`; the values of the enumeration go in
`.number`.

### What every response has besides its fields

| Field | What |
|---|---|
| `raw_ttlv`, `raw_json`, `raw_xml` | The whole response message as it arrived, in the encoding it arrived in; the other two have a null `.data`. It holds every secret of the response: not for a log ([diagnostics](diagnostics.md#the-raw-message)). |
| `extensions` | The fields of the payload with a vendor's tag, as items ([vendors](vendors.md#receiving)). |
| `unread_attributes` | With `KMIP_UNREADABLE_ATTRIBUTES_KEEP`, the attributes the library could not read, as they arrived ([options](options.md#server-compatibility)). |

## Constants

Every tag, enumeration value and mask bit of KMIP 2.0, 2.1 and 3.0 is a
constant of `kmipkit_constants.h`, generated from the tables of the
specifications. The name is the specification's, in capitals:

| Kind | Name | Example |
|---|---|---|
| Tag | `KMIP_TAG_<TAG>` | `KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM` |
| Value of an enumeration | `KMIP_<ENUMERATION>_<VALUE>` | `KMIP_CRYPTOGRAPHIC_ALGORITHM_AES`, `KMIP_STATE_ACTIVE` |
| Bit of a mask | `KMIP_<MASK>_<BIT>` | `KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT` |
| Operation | `KMIP_OPERATION_<OPERATION>` | `KMIP_OPERATION_CREATE_KEY_PAIR` |
| Type of an item | `KMIP_ITEM_TYPE_<TYPE>` | `KMIP_ITEM_TYPE_BYTE_STRING` |
| What a vendor adds | `KMIP_<VENDOR>_...` | `KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES` ([vendors](vendors.md)) |

The numbers are KMIP's own, the ones that travel in a message. A constant
is in the header if any of the three versions has it; one that the
version of the connection does not have is refused before anything is
sent.

| Function | Gives |
|---|---|
| `kmip_tag_name(tag)` | The name of a tag in the specification: `"Unique Identifier"`. Null for a tag the standard does not define. |
| `kmip_value_name(tag, value)` | The name of a value of the enumeration the tag holds: `kmip_value_name(KMIP_TAG_STATE, KMIP_STATE_ACTIVE)` is `"Active"`. The enumeration of an operation is `KMIP_TAG_OPERATION`; of a *Result Reason*, `KMIP_TAG_RESULT_REASON`. Null for a value the standard does not define. |
| `kmip_tag_wire_name(tag)`, `kmip_value_wire_name(tag, value)` | The same names as JSON and XML have them: `"UniqueIdentifier"`, `"SymmetricKey"`. From 1.6.0 on. |
| `kmip_tag_count()`, `kmip_tag_at(index)` | Every tag of KMIP 2.0, 2.1 and 3.0, in the order of their numbers. From 1.6.0 on. |
| `kmip_value_count(tag)`, `kmip_value_at(tag, index, &value)` | Every value of the enumeration the tag holds, or every bit of its mask. False beyond the last. From 1.6.0 on. |
| `kmip_mask_describe(tag, bits)` | Every bit of a mask by name: `"Encrypt \| Decrypt"`. To free with `kmip_string_free`. |
| `kmip_tag_in_version(tag, version)` | Whether a KMIP version (`KMIP_VERSION_*`) has the tag. |
| `kmip_value_in_version(tag, value, version)` | The same of a value of the enumeration, or of one bit of the mask. From 1.6.0 on. |
| `kmip_tag_from_name(name)` | The tag with that name, of the specification (`"Unique Identifier"`) or of JSON and XML (`"UniqueIdentifier"`), as it is written there; 0 if there is none. For a name read from a configuration. From 1.6.0 on. |
| `kmip_value_from_name(tag, name, &value)` | The same of a value: `kmip_value_from_name(KMIP_TAG_HASHING_ALGORITHM, "SHA-256", &value)`, or `"SHA_256"`. False if there is none: 0 is a value, that of `Success`. From 1.6.0 on. |

A program that offers a list to a person goes through one and names each:

```c
static void print_algorithms(uint32_t version)
{
    const uint32_t tag = KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM;
    uint32_t value = 0;
    for (size_t i = 0; kmip_value_at(tag, i, &value); i++) {
        if (kmip_value_in_version(tag, value, version)) {
            printf("%s\n", kmip_value_name(tag, value));
        }
    }
}
```

A *PKCS#11 Function* and a *PKCS#11 Return Code* have the names of PKCS#11
(`"C_Initialize"`, `"OK"`), from 1.6.0 on: a message has their number, which is how the library
writes them.

The names of `kmip_tag_name` and `kmip_value_name` are those of the specification, with spaces. A trace, a preview
and `kmip_item_describe` write the names of the JSON and XML encodings
instead, without spaces: `SymmetricKey`.

## Attributes

An attribute is a value with the tag that says which attribute it is. The
attributes of a request are a list, a `kmip_attributes`, built with the
tag and the value:

```c
kmip_attributes *attributes = kmip_attributes_new();
bool added = true;
added &= kmip_attributes_add_name(attributes, "payments-2027", 0);
added &= kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                         KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
added &= kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
added &= kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                  KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                      KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
added &= kmip_attributes_add_boolean(attributes, KMIP_TAG_SENSITIVE, true);
added &= kmip_attributes_add_date_time(attributes, KMIP_TAG_ACTIVATION_DATE, 1798761600);
added &= kmip_attributes_add_text(attributes, KMIP_TAG_OBJECT_GROUP, "payments");
/* ... a request points to the list, and is sent ... */
kmip_attributes_free(attributes);
```

| Function | The value of the attribute is |
|---|---|
| `kmip_attributes_add_integer` | An Integer (*Cryptographic Length*) |
| `kmip_attributes_add_mask` | A bit mask (*Cryptographic Usage Mask*): an Integer, given unsigned as the constants are |
| `kmip_attributes_add_usage` | The attribute *Cryptographic Usage Mask*, without its tag: Rust's `.usage(mask)` ([shortcuts](shortcuts.md)) |
| `kmip_attributes_add_long_integer` | A Long Integer |
| `kmip_attributes_add_enumeration` | An Enumeration (*Cryptographic Algorithm*, *State*) |
| `kmip_attributes_add_boolean` | A Boolean (*Sensitive*, *Extractable*) |
| `kmip_attributes_add_text` | A Text String (*Object Group*) |
| `kmip_attributes_add_bytes` | A Byte String |
| `kmip_attributes_add_date_time` | A Date Time, in seconds since 1970-01-01 UTC (*Activation Date*) |
| `kmip_attributes_add_interval` | An Interval, in seconds |
| `kmip_attributes_add_name` | The attribute *Name*: the text and its type (`KMIP_NAME_TYPE_*`; 0 is *Uninterpreted Text String*) |
| `kmip_attributes_add_item` | Any item: a structure (*Link*, *Cryptographic Parameters*, a vendor's attribute). The list takes the item. |
| `kmip_attributes_add_raw` | An item sent as it is, unchecked ([vendors](vendors.md#what-a-server-accepts-and-kmip-does-not-say)). The list takes the item. |

Each returns `false`, and adds nothing, if the list is null, the tag is not
a tag, or the value is not one (a null item; a text that is null or not
UTF-8; an item nested more than 128 levels deep, the most that is read).
The list stays as it was, and the call that uses it fails with
`KMIP_STATUS_INVALID_ARGUMENT`, before anything is sent, with what was not added and why:
make another list. (A message has 64 levels at most: a request with an item
that takes it further fails with `KMIP_STATUS_INVALID_REQUEST`, and nothing is
sent.) The calls can be chained and checked once, as above.
`kmip_item_add` does the same with a structure. From 1.4.0 on, the
[logs](diagnostics.md#the-librarys-logs) say it too, as a warning:

```text
Object Group was not added to a list of attributes: the text is not UTF-8
```

The values are checked later, when the request that carries the list is
sent: each attribute against the specification (its type, and whether the
KMIP version of the connection has it), before anything goes to the
server. A mistake is `KMIP_STATUS_INVALID_REQUEST` with a message that
names the attribute. An Integer given for *Cryptographic Algorithm*,
which is an Enumeration:

<!-- c-output: guide#attribute-type -->
```text
INVALID_REQUEST: KMIPKit: the request is not valid KMIP: Cryptographic Algorithm must be a Enumeration, found a Integer
```

The attributes of a response are a list too, read by tag or by position.
Each attribute is an item:

```c
kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
request.unique_identifier.text = id;
kmip_get_attributes_response response = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
if (kmip_get_attributes(client, &request, &response, &error) == KMIP_STATUS_OK) {
    uint32_t state = 0;
    if (kmip_item_get_enumeration(kmip_attributes_get(response.attributes, KMIP_TAG_STATE),
                                  &state)) {
        const char *shown = kmip_value_name(KMIP_TAG_STATE, state); /* null: a vendor's own */
        printf("state: %s\n", shown != NULL ? shown : "?");
    }
    char *name = kmip_attributes_copy_name(response.attributes); /* the first Name, or null */
    printf("%zu attributes, called %s\n", kmip_attributes_count(response.attributes),
           name != NULL ? name : "nothing");
    kmip_string_free(name);
    for (size_t i = 0; i < kmip_attributes_count(response.attributes); i++) {
        const kmip_item *attribute = kmip_attributes_at(response.attributes, i);
        const char *tag = kmip_tag_name(kmip_item_tag(attribute)); /* null: a vendor's own */
        printf("%s\n", tag != NULL ? tag : "an attribute of the vendor");
    }
}
kmip_response_free(&response);
```

| Function | Gives |
|---|---|
| `kmip_attributes_get(list, tag)` | The first attribute with that tag, or null |
| `kmip_attributes_count(list)`, `kmip_attributes_at(list, index)` | How many, and each |
| `kmip_attributes_copy_name(list)` | The text of the first *Name*, to free with `kmip_string_free` |

All of them accept a null list (a response without attributes) and answer
null or 0.

### Every attribute by its name

From 1.4.0 on, each attribute of KMIP also has a function that adds it, with the type of its
value, and one that reads it, so that no tag is needed:
`kmip_attributes_add_<name>` and `kmip_attributes_get_<name>`, or
`kmip_attributes_copy_<name>` for a text, to free with `kmip_string_free`:

```c
kmip_attributes *limited = kmip_attributes_new();
kmip_attributes_add_comment(limited, "rotated each quarter");
kmip_attributes_add_activation_date(limited, 1767225600);

kmip_usage_limits limits = KMIP_USAGE_LIMITS_INIT;
limits.total = 1000;
limits.unit = KMIP_USAGE_LIMITS_UNIT_OBJECT;
if (kmip_attributes_add_usage_limits(limited, &limits, &error) == KMIP_STATUS_OK) {
    kmip_usage_limits read = KMIP_USAGE_LIMITS_INIT;
    bool found = false;
    if (kmip_attributes_get_usage_limits(limited, &read, &found, &error) == KMIP_STATUS_OK &&
        found) {
        printf("%lld\n", (long long)read.total);
        kmip_usage_limits_free(&read);
    }
}
kmip_attributes_free(limited);
```

One that cannot be added (a text that is not UTF-8, a structure that lacks a
field) is `false`, or the status that says what the structure lacks: the list
stays without it.

The first attribute of that name is read, and `false` (a null pointer for a text or bytes) if the list has none, or
has it as another type than KMIP says: its item is still there, by tag. One that
is a structure ([below](#every-structure-as-a-structure-of-c)) says in `found`
whether it is there, and fails if it cannot be read.
The links of KMIP 3.0 (*Private Key Link*, *Next Link*...) are each an
attribute that only 3.0 has; *Link* is the one of 2.0 and 2.1.

## Items: any structure of KMIP

A field that is a structure of the specification (*Cryptographic
Parameters*, a *Key Wrapping Specification*, a *Revocation Reason*, a
managed object) is given as an item: a tag with a value, or a structure of
items. This is what makes the header complete: there is nothing in the
protocol that cannot be written this way.

```c
/* AES-GCM with a tag of 16 bytes, item by item. */
kmip_item *parameters = kmip_item_structure(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
bool built = true;
built &= kmip_item_add(parameters, kmip_item_enumeration(KMIP_TAG_BLOCK_CIPHER_MODE,
                                                         KMIP_BLOCK_CIPHER_MODE_GCM));
built &= kmip_item_add(parameters, kmip_item_integer(KMIP_TAG_IV_LENGTH, 96));
built &= kmip_item_add(parameters, kmip_item_integer(KMIP_TAG_TAG_LENGTH, 16));

kmip_encrypt_request request = KMIP_ENCRYPT_REQUEST_INIT;
request.unique_identifier.text = key;
request.cryptographic_parameters = parameters;   /* the request points to it */
request.data.data = (const uint8_t *)"attack at dawn";
request.data.len = 14;

kmip_encrypt_response response = KMIP_ENCRYPT_RESPONSE_INIT;
if (built && kmip_encrypt(client, &request, &response, &error) == KMIP_STATUS_OK) {
    printf("%zu bytes of ciphertext\n", response.data.len);
}
kmip_response_free(&response);
kmip_item_free(parameters);
```

`kmip_item_add` takes the item it is given, whatever happens
([memory](memory.md#the-functions-that-take-what-they-are-given)), and
returns whether it was added. The items of a structure can be added in any
order: the library writes them in the order of the specification.

The structures almost every program builds have a function that makes them
from named fields ([below](#structures-from-named-fields)): the same
parameters are `kmip_item_cryptographic_parameters`.

### Structures from named fields

What the Rust API has as types (`CryptographicParameters`,
`RevocationReason`, `KeyBlock`...), C has as functions that make the item
from named fields. Each is written by the Rust type, so the item is what
the specification says, and each returns null if what it was given is not
valid (a structure without its size, text that is not UTF-8, a required
value that is 0).

| Function | Makes | For |
|---|---|---|
| `kmip_item_cryptographic_parameters(&parameters)` | *Cryptographic Parameters* from a `kmip_cryptographic_parameters` (`KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT`): an enumeration left out with 0, a number or Boolean with a null pointer, bytes with null `data`. The fields of KMIP 3.0 make a request of an older version fail when it is sent. | `cryptographic_parameters` of *Encrypt*, *Decrypt*, *Sign*, *Signature Verify*, *MAC*, *Hash*...; an attribute |
| `kmip_item_cryptographic_domain_parameters(curve, qlength)` | *Cryptographic Domain Parameters*; 0 leaves either out | An attribute of *Create Key Pair* (`kmip_attributes_add_item`) |
| `kmip_item_revocation_reason(code, message)` | *Revocation Reason*; `message` may be null | `revocation_reason` of *Revoke* |
| `kmip_item_attribute_reference(tag)` | *Attribute Reference* to the attribute of a tag (a standard one, or one with a tag of a vendor): an Enumeration whose value is the tag; a vendor attribute, named by its vendor and its name, has `kmip_item_vendor_attribute_reference` ([vendors](vendors.md#vendor-attributes-by-vendor-and-name)) | `attribute_reference` of *Delete Attribute*, `attribute_references` of *Get Attributes* |
| `kmip_item_name(value)` | *Name* of type *Uninterpreted Text String*, sent as the connection's version writes it (a structure in 2.x, text in 3.0) | `new_attribute` of *Add Attribute*, *Modify Attribute*; a list of attributes |
| `kmip_item_key_block(format, material, len, algorithm, length)` | *Key Block* in the clear; 0 leaves the algorithm or the length out | What the objects below hold |
| `kmip_item_symmetric_key(block)`, `kmip_item_private_key(block)`, `kmip_item_public_key(block)` | The object around a key block, which they take ([memory](memory.md#the-functions-that-take-what-they-are-given)) | `object` of *Register* |
| `kmip_item_secret_data(type, block)` | *Secret Data* around a key block they take (`KMIP_KEY_FORMAT_TYPE_OPAQUE` usually) | `object` of *Register* |
| `kmip_item_certificate(type, value, len)` | *Certificate* (DER for `KMIP_CERTIFICATE_TYPE_X_509`) | `object` of *Register* |
| `kmip_item_cosmian_certificate_attributes(&fields)` | *Certificate Attributes* of Eviden KMS (formerly Cosmian KMS), from a `kmip_cosmian_certificate_attributes` (`KMIP_COSMIAN_CERTIFICATE_ATTRIBUTES_INIT`), every field written, a null one empty | *Certify* on that server ([vendors](vendors.md)) |

```c
/* AES-GCM with a tag of 16 bytes, by name. */
int32_t iv_length = 96;
int32_t tag_length = 16;
kmip_cryptographic_parameters gcm = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
gcm.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_AES;
gcm.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_GCM;
gcm.iv_length = &iv_length;
gcm.tag_length = &tag_length;
kmip_item *parameters = kmip_item_cryptographic_parameters(&gcm);

/* A key the program has, here in a file, to register: 32 bytes, AES-256. */
uint8_t material[32];
FILE *file = fopen("aes.key", "rb");
bool read = file != NULL && fread(material, 1, sizeof material, file) == sizeof material;
if (file != NULL) {
    fclose(file);
}
kmip_item *object = kmip_item_symmetric_key(kmip_item_key_block(
    KMIP_KEY_FORMAT_TYPE_RAW, material, sizeof material, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 256));

/* A second name, for Add Attribute. */
kmip_item *alias = kmip_item_name("backups-alias");

if (read && parameters != NULL && object != NULL && alias != NULL) {
    /* ... the requests point to them ... */
}
kmip_item_free(parameters);
kmip_item_free(object);
kmip_item_free(alias);
```

The fields of `kmip_cryptographic_parameters` are those of *Cryptographic
Parameters*, by the same names; seven are of KMIP 3.0 (`kem_algorithm`,
`deterministic`, `context_string`, `input_key_material`, `internal`,
`external_mu`, `random`) and make a request of an older version fail when
it is sent:

| Kind | Fields | Left out with |
|---|---|---|
| Enumerations (`KMIP_<FIELD>_*`) | `block_cipher_mode`, `padding_method`, `hashing_algorithm`, `key_role_type`, `digital_signature_algorithm`, `cryptographic_algorithm`, `mask_generator`, `mask_generator_hashing_algorithm`, `kem_algorithm` | 0 |
| Numbers (`const int32_t *`) | `iv_length`, `tag_length`, `fixed_field_length`, `invocation_field_length`, `counter_length`, `initial_counter_value`, `salt_length`, `trailer_field` | null |
| Booleans (`const bool *`) | `random_iv`, `deterministic`, `internal`, `external_mu` | null |
| Bytes (`kmip_bytes`) | `p_source`, `context_string`, `input_key_material`, `random` | null `data` |

The versions of a *Discover Versions* response are items too:
`kmip_item_get_protocol_version(item, &version)` reads one as the header
numbers versions (`KMIP_VERSION_2_1` for 2.1; a version this library does
not speak, such as 1.4, is numbered the same way), and
`kmip_version_name(version)` writes it as people do, `"2.1"`: text of the
library, not freed. The same name prints `kmip_client_version(client)`.

```c
kmip_discover_versions_request ask = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
kmip_discover_versions_response offered = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
if (kmip_discover_versions(client, &ask, &offered, &error) == KMIP_STATUS_OK) {
    for (size_t i = 0; i < offered.protocol_versions.count; i++) {
        uint32_t version = 0;
        if (kmip_item_get_protocol_version(offered.protocol_versions.items[i], &version)) {
            printf("the server speaks KMIP %s\n", kmip_version_name(version));
        }
    }
}
kmip_response_free(&offered);
printf("this connection speaks KMIP %s\n", kmip_version_name(kmip_client_version(client)));
```

### Making an item

| Function | Type |
|---|---|
| `kmip_item_structure(tag)` | A structure, empty |
| `kmip_item_integer`, `kmip_item_long_integer` | Integer, Long Integer |
| `kmip_item_big_integer(tag, data, len)` | Big Integer: two's complement, big endian |
| `kmip_item_enumeration(tag, value)` | Enumeration |
| `kmip_item_mask(tag, bits)` | An Integer that is a bit mask, given unsigned |
| `kmip_item_boolean` | Boolean |
| `kmip_item_text(tag, text)` | Text String |
| `kmip_item_bytes(tag, data, len)` | Byte String |
| `kmip_item_date_time(tag, seconds)` | Date Time |
| `kmip_item_date_time_extended(tag, microseconds)` | Date Time Extended |
| `kmip_item_interval(tag, seconds)` | Interval |
| `kmip_item_identifier`, `kmip_item_reference`, `kmip_item_name_reference` | The three types KMIP 3.0 adds for identifiers |
| `kmip_item_unique_identifier(tag, text, version)` | The identifier of an object inside a structure, in the type the KMIP version gives it |
| `kmip_item_text_of(tag, item_type, text, len)` | A Text String, Identifier, Reference or Name Reference (`KMIP_ITEM_TYPE_*`) of `len` bytes, zero bytes included, which C text cannot hold: what `kmip_item_get_text` gives of an item that was read. From 1.4.0 on |
| `kmip_item_clone(item)` | A copy |

Each returns null if it cannot make the item (a tag that is not one, a
text that is null or not UTF-8), and `kmip_item_add` refuses a null child,
so a mistake anywhere shows in the one check at the end.

The type of an item inside a structure must be the one the KMIP version
of the connection expects. It differs between versions for few fields: an
identifier inside a structure is a Text String in 2.x and an Identifier in
3.0, and `kmip_item_unique_identifier` builds the right one from
`kmip_client_version(client)`.

Some items that are often needed:

| What | How |
|---|---|
| An *Attribute Reference* (*Get Attributes*, *Delete Attribute*) | `kmip_item_attribute_reference(KMIP_TAG_STATE)`: an Enumeration whose value is the tag of the attribute ([above](#structures-from-named-fields)) |
| An attribute alone (*Add Attribute*, *Set Attribute*) | The item of the attribute: `kmip_item_text(KMIP_TAG_OBJECT_GROUP, "payments")`; a *Name*, `kmip_item_name("payments-key")` |
| The key that wraps, inside *Encryption Key Information* | `kmip_item_unique_identifier(KMIP_TAG_UNIQUE_IDENTIFIER, wrapping_key, kmip_client_version(client))` |
| A *Link* | `kmip_item_link(KMIP_LINK_TYPE_PRIVATE_KEY_LINK, private_key, kmip_client_version(client))`: a *Link* in KMIP 2.x, and in 3.0, which has none, the attribute of that kind of link |

### Reading an item

What a response holds as an item (a key, a certificate, an attribute) is
read with:

| Function | Gives |
|---|---|
| `kmip_item_tag`, `kmip_item_type` | Its tag, and its type (`KMIP_ITEM_TYPE_*`); 0 for a null item |
| `kmip_item_child(item, tag)` | The first item with that tag directly inside a structure |
| `kmip_item_find(item, tag)` | The first item with that tag at any depth |
| `kmip_item_equal(item, other)` | Whether the two are the same: their tags, types and values, and those of all that is inside. A *Big Integer* is its bytes: `01` is not `00 01`. Two null are equal. From 1.6.0 on |
| `kmip_item_count`, `kmip_item_at` | The items of a structure, by position |
| `kmip_item_get_integer`, `kmip_item_get_long_integer`, `kmip_item_get_enumeration`, `kmip_item_get_boolean`, `kmip_item_get_date_time`, `kmip_item_get_interval` | The value, through a pointer; `false`, and the pointer untouched, if the item is null or of another type |
| `kmip_item_get_text`, `kmip_item_get_bytes` | The text or the bytes inside the item, as a `kmip_bytes` (no zero byte at the end of a text); `.data` null if the item has none |
| `kmip_item_copy_text` | The text as C text, to free with `kmip_string_free`; null if it has a zero byte, which C text cannot hold |
| `kmip_item_describe(item, names)` | The whole item as text for a person, with what may be secret hidden; to free with `kmip_string_free`. With `names`, a `kmip_naming` or null, the items and values of the products in its `vendors` are written by their names instead of their numbers ([vendors](vendors.md#json-and-xml)) |

Every one of them accepts a null item, so a path can be followed without
checking each step:

```c
/* The format of a key: Symmetric Key > Key Block > Key Format Type. */
static void print_format(const kmip_item *object)
{
    uint32_t format = 0;
    const kmip_item *block = kmip_item_child(object, KMIP_TAG_KEY_BLOCK);
    if (kmip_item_get_enumeration(kmip_item_child(block, KMIP_TAG_KEY_FORMAT_TYPE), &format)) {
        const char *name = kmip_value_name(KMIP_TAG_KEY_FORMAT_TYPE, format);
        printf("%s\n", name != NULL ? name : "a format of the vendor");
    }
}
```

For the commonest reading there is one function: `kmip_object_key_bytes`
gives the bytes of the key or secret of an object, in any format whose
*Key Material* is bytes, as long as it is not wrapped; on anything else (a
certificate, a wrapped key) it fails and says what to read instead
([keys](keys.md#importing-and-exporting-keys)).

### Items and the three encodings

An item can be written to and read from TTLV, JSON or XML without a
connection: to store one, or to read a message captured elsewhere.

```c
kmip_item *item = kmip_item_text(KMIP_TAG_OBJECT_GROUP, "payments");
kmip_buffer json = KMIP_BUFFER_INIT;
if (kmip_item_encode(item, KMIP_ENCODING_JSON, NULL, &json, &error) == KMIP_STATUS_OK) {
    printf("%.*s\n", (int)json.len, (const char *)json.data);  /* no zero byte at its end */

    kmip_item *back = NULL;
    if (kmip_item_decode(KMIP_ENCODING_JSON, json.data, json.len, NULL, &back, &error) ==
        KMIP_STATUS_OK) {
        kmip_item_free(back);
    }
}
kmip_buffer_free(&json);
kmip_item_free(item);
```

`KMIP_ENCODING_TTLV`, `KMIP_ENCODING_JSON` and `KMIP_ENCODING_XML` are
the three. The null is for a `kmip_naming`, a vendor's names
([vendors](vendors.md#json-and-xml)), and in `kmip_item_decode` for a
`kmip_reading`, which has them and the limits.

`kmip_item_decode` reads TTLV of any size, and JSON and XML up to 16 MiB,
nested up to 64 levels, if it is given no `kmip_reading`. For bytes the program
does not trust, give one: `max_message_size` is the most bytes, in the three
encodings, `max_depth` the deepest nesting, and `max_message_items` the most
items, counting each structure and each field. 0 is the default of each: 16 MiB,
for TTLV too, 64 levels, and 262,144 items, or one for each 64 bytes of the first
limit if that is more; the depth is at most 128. What is beyond a limit is
`KMIP_STATUS_INVALID_ARGUMENT`, as anything else that cannot be read.

```c
kmip_item *written = kmip_item_text(KMIP_TAG_OBJECT_GROUP, "payments");
kmip_buffer ttlv = KMIP_BUFFER_INIT;
kmip_item *read = NULL;
/* At most 64 KiB, nested 8 levels at most; no names of a vendor. */
kmip_reading how = KMIP_READING_INIT;
how.max_message_size = 64 * 1024;
how.max_depth = 8;
if (kmip_item_encode(written, KMIP_ENCODING_TTLV, NULL, &ttlv, &error) == KMIP_STATUS_OK &&
    kmip_item_decode(KMIP_ENCODING_TTLV, ttlv.data, ttlv.len, &how, &read, &error) ==
        KMIP_STATUS_OK) {
    kmip_item_free(read);
}
kmip_buffer_free(&ttlv);
kmip_item_free(written);
```

### Every structure as a structure of C

From 1.4.0 on, each structure of KMIP the Rust API has as a type is a structure of C too,
with the same fields: `kmip_usage_limits`, `kmip_key_wrapping_specification`,
`kmip_digest`, `kmip_split_key`, `kmip_opaque_object`, `kmip_key_block` and
the rest, all in `kmipkit_operations.h`. Each has three functions:

| Function | What it does |
|---|---|
| `kmip_usage_limits_to_item(&value, &item, &error)` | Makes the item that a request, a list of attributes or another item takes, to free with `kmip_item_free` |
| `kmip_usage_limits_from_item(item, &value, &error)` | Fills the structure with what an item of a response says |
| `kmip_usage_limits_free(&value)` | Frees what `_from_item` gave, and erases its secrets |

A structure starts from its `_INIT` macro, and an absent field is what it is
in a request: 0 for an enumeration, a null pointer for a number, a text or a
structure, null `data` for bytes. One inside another is given by its address,
with no item in between:

```c
/* Ask for a key wrapped with AES Key Wrap by the key `wrapping_key`. */
kmip_cryptographic_parameters key_wrap = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
key_wrap.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_NISTKEYWRAP;
kmip_key_information with = KMIP_KEY_INFORMATION_INIT;
with.unique_identifier.text = wrapping_key;
with.cryptographic_parameters = &key_wrap;
kmip_key_wrapping_specification wrapping = KMIP_KEY_WRAPPING_SPECIFICATION_INIT;
wrapping.wrapping_method = KMIP_WRAPPING_METHOD_ENCRYPT;
wrapping.encryption_key_information = &with;

kmip_item *specification = NULL;
if (kmip_key_wrapping_specification_to_item(&wrapping, &specification, &error) ==
    KMIP_STATUS_OK) {
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier.text = key;
    get.key_wrapping_specification = specification;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    kmip_symmetric_key wrapped = KMIP_SYMMETRIC_KEY_INIT;
    if (kmip_get(client, &get, &got, &error) == KMIP_STATUS_OK &&
        kmip_symmetric_key_from_item(got.object, &wrapped, &error) == KMIP_STATUS_OK) {
        printf("%zu bytes of wrapped key\n", wrapped.key_block->wrapped_key_value.len);
    }
    kmip_symmetric_key_free(&wrapped);
    kmip_response_free(&got);
}
kmip_item_free(specification);
```

What to know of them
([decision 0065](../decisions/0065-a-type-for-every-structure.md)):

- **A whole message.** `kmip_request_message` and `kmip_response_message` are written in the version of their header.
  The library writes the *Batch Count* of KMIP 2.x, and a header on its own has none.
  Messages, headers and batch items each have `_to_item`, `_from_item` and `_free`.
  The message that a request hook is given is read with
  `kmip_request_message_from_item(message, &request, &error)`, and one that arrived (`raw_ttlv`), once decoded
  (`kmip_item_decode`), with `kmip_response_message_from_item`.
  A payload is written as it is given: make it with the version of the header.
  A result that says *Operation Failed* and has no *Result Reason* is read, but it is an error to write it.
  A field that is not given is 0: a result says *Success*, and a response header the year 1970, until you say them.
- **Other structures** are written as KMIP 2.1 writes them,
  or as 3.0 if they have fields only 3.0 has. A request sends each as its
  connection's version does, or fails if that version cannot say it. One of a
  response is read whatever its version.
- **Nothing is lost without a word.** A value of an enumeration the library
  does not know is given as its number. A field the structure has no place
  for, a required one that is absent or one repeated where it cannot be is an
  error that names it, `KMIP_STATUS_INVALID_ARGUMENT`: the structure is left as
  it was and the item can still be read with `kmip_item_*`.
- **The key of a `kmip_key_block` is one of three**: `key_material`, the
  bytes of most formats; `key_material_structure`, an item that
  `kmip_transparent_rsa_private_key` and the other transparent formats make
  and read (and `kmip_seed_private_key`); or `wrapped_key_value`, with
  `key_wrapping_data`.
- **Two of them have a `tag`**, because their item may have one of two.
  `kmip_key_information` is an *Encryption Key Information* or, with
  `KMIP_TAG_MAC_SIGNATURE_KEY_INFORMATION`, a *MAC/Signature Key
  Information*; `kmip_rng_parameters` is *RNG Parameters* or, with
  `KMIP_TAG_RANDOM_NUMBER_GENERATOR`, a *Random Number Generator*. 0 is the
  first. Reading an item fills it, so what is read is written with the same
  tag; inside another structure the field decides it.
- **A credential for a request's header** is `kmip_credential_device`,
  `kmip_credential_attestation`, `kmip_credential_one_time_password`,
  `kmip_credential_hashed_password`, `kmip_credential_ticket`,
  `kmip_credential_username_and_password` or, in KMIP 3.0 only,
  `kmip_credential_password` and `kmip_credential_certificate`: its item goes in `credentials` of
  `kmip_options` or in `kmip_client_add_credential`. The credentials KMIP 3.0
  stores as objects are `kmip_password_credential`, `kmip_device_credential`,
  `kmip_otp_credential` and `kmip_hashed_password_credential`.
- `kmip_type_to_item`, `kmip_type_from_item` and `kmip_type_free` are the
  functions behind all of them, with the number of the type
  (`KMIP_TYPE_USAGE_LIMITS`...): what a binding for another language calls.

## More than the fields of a request

Three things travel with a request that are not fields of its payload, and
a request may be written and read in forms of its own. They are given in a
`kmip_call`, to `kmip_send_with`: `kmip_send` with one parameter more.

| Field of `kmip_call` | Default | Meaning |
|---|---|---|
| `asynchronous` | 0: nothing is said, which a server takes as Prohibited | Whether the server may answer later: `KMIP_ASYNCHRONOUS_INDICATOR_OPTIONAL`, `_MANDATORY` or `_PROHIBITED` ([batches](batches.md#asynchronous-operations)). |
| `extensions` | none | Fields of a vendor sent after those of the request ([vendors](vendors.md#sending)). |
| `values_as_given` | `false` | Send enumeration values as the numbers given, without checking that the KMIP version of the connection defines them ([vendors](vendors.md#what-a-server-accepts-and-kmip-does-not-say)). |
| `send_once` | `false` | The request is not sent again once it may have reached the server, whatever `retry` says of its operation. For a request that is one of several: `kmipkit_agility` sets it. In the call of a batch (`kmip_batch_set_call`), of all of it. From 2.0.0 on. |
| `mask_names`, `enumeration_names` and the other settings of a message | 0: what the connection says | The forms of JSON and XML and how strictly the response is read, for this request only ([options](options.md#one-request-kmip_call)). |

```c
kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
kmip_create_response response = KMIP_CREATE_RESPONSE_INIT;

kmip_call call = KMIP_CALL_INIT;
call.asynchronous = KMIP_ASYNCHRONOUS_INDICATOR_OPTIONAL;
kmip_status status =
    kmip_send_with(client, KMIP_OPERATION_CREATE, &request, &call, &response, &error);
kmip_response_free(&response);
```

`kmip_send` and `kmip_send_with` take the operation as a number
(`KMIP_OPERATION_*`) and the two structures as `void *`: the compiler
cannot check that they are the ones of that operation, so prefer the typed
function when there is no `kmip_call` to give. `kmip_request_validate`,
`kmip_request_preview`, `kmip_send_raw`, `kmip_async_send_with`,
`kmip_async_send_raw`, `kmip_async_request_validate` and
`kmip_async_request_preview` take a `kmip_call` too; null is the same as
`KMIP_CALL_INIT`.

## A payload you write yourself

`kmip_send_operation` takes the number of an operation of KMIP, from 1.5.0 on,
and its *Request Payload* as an item with the fields you write: for a field that
its own structure does not have. The payload of the answer comes back as an item,
unread:

```c
kmip_item *payload = kmip_item_structure(KMIP_TAG_REQUEST_PAYLOAD);
kmip_item_add(payload, kmip_item_text(KMIP_TAG_UNIQUE_IDENTIFIER, id));
kmip_item *answer = NULL;
if (kmip_send_operation(client, KMIP_OPERATION_GET, payload, NULL, &answer, &error) ==
    KMIP_STATUS_OK) {
    const kmip_item *key = kmip_item_child(answer, KMIP_TAG_SYMMETRIC_KEY);
    printf("%s\n", key != NULL ? "a symmetric key" : "another object");
}
kmip_item_free(answer);
kmip_item_free(payload);
```

The fields are sent as given: the library checks none of them, and the server
says what is wrong with them. The rest is as in the operation's own function: the
credentials, the request hook, whether it is sent again, and that the answer is
about the object the payload names. An operation the KMIP version of the
connection does not have, and a number that is of no operation, are a
`KMIP_STATUS_INVALID_REQUEST`, and nothing is sent. `kmip_async_send_operation`
does it without waiting, and `kmip_batch_add_operation` in a batch, whose answer
`kmip_batch_get_payload` gives.

## A message already encoded

`kmip_client_exchange` sends a whole request message that the program encoded, in
TTLV, through the connection of the client, and gives the answer in TTLV: to send
again a message that was kept, or to see what a server does with one that is not
valid. From 1.5.0 on.

```c
static kmip_status send_kept(kmip_client *client, const kmip_buffer *message,
                             kmip_error **error)
{
    kmip_buffer answer = KMIP_BUFFER_INIT;
    kmip_status status =
        kmip_client_exchange(client, message->data, message->len, NULL, &answer, error);
    if (status == KMIP_STATUS_OK) {
        printf("%zu bytes\n", answer.len);
    }
    kmip_buffer_free(&answer);
    return status;
}
```

**The credentials of the client are not added**: the message has to have its own,
or the server has to know the client by its certificate. The message is sent as
it is, and the answer is not judged: a refusal of the server is an answer as any
other, not an error. What is of the connection holds: its limits of size, its
time limits (`kmip_call.exchange_timeout_ms` for this message), its encoding (a
connection in JSON or XML translates the two), opening it again when it was lost,
and the trace. A message that may have reached the server is never sent again. The
[request hook](request-hook.md) is shown it, and lets it go or refuses it.
`kmip_async_exchange` does it without waiting: the `response` of its completion
function is a `const kmip_bytes *`, lent for the call.

### The payload as an item

The payload that goes in such a message is made from the structure of the request, and the one of an
answer is read into the structure of the response, both in the version of the message. From 1.6.0 on.

| Function | What it does |
|---|---|
| `kmip_request_to_item(operation, &request, version, &payload, &error)` | The *Request Payload* of a request, to free with `kmip_item_free`. What the version cannot say is a `KMIP_STATUS_INVALID_REQUEST`. |
| `kmip_request_from_item(operation, payload, version, &request, &owner, &error)` | Fills a request with what an item says: what a transport of the program gets, or a [request hook](request-hook.md) sees. What its fields point to is of `owner`, to free with `kmip_owner_free`. |
| `kmip_response_from_item(operation, payload, version, &response, &error)` | Fills a response with what an item says, to free with `kmip_response_free`. |
| `kmip_response_to_item(operation, &response, version, &payload, &error)` | The *Response Payload* of a response, with its `extensions`, for a transport that answers by itself. |

```c
static kmip_status get_by_hand(kmip_client *client, const char *id, kmip_get_response *response,
                               kmip_error **error)
{
    const uint32_t version = kmip_client_version(client);
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_item *payload = NULL, *answer = NULL;
    kmip_status status =
        kmip_request_to_item(KMIP_OPERATION_GET, &request, version, &payload, error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_send_operation(client, KMIP_OPERATION_GET, payload, NULL, &answer, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_response_from_item(KMIP_OPERATION_GET, answer, version, response, error);
    }
    kmip_item_free(payload);
    kmip_item_free(answer);
    return status;
}
```

They are for every operation (`KMIP_OPERATION_*`). An item that is not the payload of that operation is a
`KMIP_STATUS_INVALID_ARGUMENT` that names the field. The whole message, with its
header and its batch items, [has its types too](#every-structure-as-a-structure-of-c): `kmip_request_message` and `kmip_response_message`.
