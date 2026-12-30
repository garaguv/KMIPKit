# Vendor extensions

Part of the [C guide](../c-abi.md). KMIP lets a vendor add tags and
enumeration values of its own. How the library treats them, and why, is
in [vendors.md](../vendors.md); this page is how each thing there is
written in C.

A program that uses only what KMIP defines needs nothing of this page.

## What the header has for a vendor

A vendor's tags and values are numbers like the standard ones, in the
ranges KMIP leaves to vendors:

| Constant | What |
|---|---|
| `KMIP_TAG_EXTENSION_FIRST`, `KMIP_TAG_EXTENSION_LAST` | The range of tags of vendors: `0x540000` to `0x54FFFF`. |
| `KMIP_ENUMERATION_EXTENSION_FIRST` | The first enumeration value of vendors: `0x80000000`. |
| `KMIP_<VENDOR>_TAG_<TAG>` | A tag a product adds: `KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES`. |
| `KMIP_<VENDOR>_<ENUMERATION>_<VALUE>` | A value a product adds to an enumeration of KMIP: `KMIP_COSMIAN_BLOCK_CIPHER_MODE_GCM_SIV`. |

The constants are generated from the same tables as the Rust ones
(`vendors/` in the repository). One product is included, Eviden KMS (formerly Cosmian KMS)
([what is included](../vendors.md#what-is-included)).

Eviden KMS still identifies itself by its old name, `Cosmian KMS`, and its profile and its
vendor names keep it.

The same numbers can be looked up by name when the program runs, for a
product chosen then:

| Function | Gives |
|---|---|
| `kmip_vendor_product_count()`, `kmip_vendor_product_at(index)` | The products the library has the extensions of, by full name. |
| `kmip_vendor_product(name)` | The full name of a product from its name or its first word: `"Cosmian KMS"` for `"cosmian"`. Null if the library knows none called so. |
| `kmip_vendor_tag(product, name)` | The number of a tag from the name the vendor writes it with in JSON and XML: `kmip_vendor_tag("Cosmian KMS", "CertificateAttributes")`. 0 if not known. |
| `kmip_vendor_value(product, tag, name)` | The number of a value the vendor adds to the enumeration of the standard tag `tag`. 0 if not known. |
| `kmip_vendor_tag_count(product)`, `kmip_vendor_tag_at(product, index)` | Every tag the product adds, each a `kmip_vendor_entry`: its number, names and type, and the versions of the product that have it. From 1.4.0 on. |
| `kmip_vendor_value_count(product)`, `kmip_vendor_value_at(product, index)` | The same for every value it adds to an enumeration, with the name of the enumeration and its tags. From 1.4.0 on. |

A `kmip_vendor_entry` is lent by the library, for as long as the program
runs:

| Field | What |
|---|---|
| `value` | The number of the tag, or of the value. |
| `item_type` | The type of a tag's value (`KMIP_ITEM_TYPE_*`); 0 for an enumeration value. |
| `name`, `wire_name` | A name for people, and the one the product uses in JSON and XML (null if it is always written in hexadecimal). |
| `enumeration`, `tags` | For a value: the name of its enumeration, and the standard tags that hold it. |
| `since`, `introduced`, `until` | The first version of the product known to have it, whether it was introduced there or that is only the oldest version checked, and the last version that has it (null while it is still there). |

```c
size_t count = kmip_vendor_value_count("Cosmian KMS");
for (size_t i = 0; i < count; i++) {
    const kmip_vendor_entry *entry = kmip_vendor_value_at("Cosmian KMS", i);
    printf("%s: 0x%08X %s\n", entry->enumeration, entry->value, entry->name);
}
```

## Sending

A vendor's item goes where the standard one would.

```c
/* A value the vendor adds to an enumeration of KMIP: where the standard value goes. */
kmip_attributes *attributes = kmip_attributes_new();
bool built = kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                             KMIP_COSMIAN_CRYPTOGRAPHIC_ALGORITHM_COVERCRYPT);

/* An attribute with a tag of the vendor (KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES):
 * an item, added to the list, which takes it. */
kmip_cosmian_certificate_attributes fields_of_it = KMIP_COSMIAN_CERTIFICATE_ATTRIBUTES_INIT;
fields_of_it.subject_cn = "www.example.com";
built &= kmip_attributes_add_item(attributes,
                                  kmip_item_cosmian_certificate_attributes(&fields_of_it));

kmip_certify_request request = KMIP_CERTIFY_REQUEST_INIT;
request.unique_identifier.text = public_key;
request.attributes = attributes;

/* A field of the request payload with a tag of the vendor: in a kmip_call. This
 * one only shows where it goes: which fields a server takes, its maker says. */
kmip_item *field = kmip_item_text(KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES, "a field");
const kmip_item *const fields[] = {field};
kmip_call call = KMIP_CALL_INIT;
call.extensions.items = fields;
call.extensions.count = 1;

kmip_certify_response response = KMIP_CERTIFY_RESPONSE_INIT;
kmip_status status = KMIP_STATUS_INVALID_ARGUMENT;
if (built) {
    status = kmip_send_with(client, KMIP_OPERATION_CERTIFY, &request, &call, &response, &error);
}
kmip_response_free(&response);
kmip_item_free(field);            /* the call only pointed to it */
kmip_attributes_free(attributes);
```

- A vendor's value is always sent as the number given: the library does
  not check it against the KMIP version.
- `extensions` belongs to one call of `kmip_send_with` (or
  `kmip_async_send_with`). `kmip_batch_set_extensions` gives fields to one
  request of a batch.
- An attribute with a tag of the vendor is asked for and deleted by that
  tag, as a standard one is:
  `kmip_item_attribute_reference(KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES)`.

[`certificate.c`](../../crates/kmipkit-ffi/examples/certificate.c) sends
a vendor's attribute this way when it is told the server is that product.

### Vendor attributes by vendor and name

A *Vendor Attribute* has no tag of its own: it is named by its *Vendor
Identification* and its *Attribute Name*, both compared exactly
([vendors.md](../vendors.md#vendor-attributes-by-vendor-and-name)). Four functions
of the header take the two texts:

```c
/* Set it: its vendor, its name and its value. */
kmip_item *tier = kmip_item_vendor_attribute(
    "example", "tier", kmip_item_text(KMIP_TAG_ATTRIBUTE_VALUE, "gold"));
kmip_add_attribute_request add = KMIP_ADD_ATTRIBUTE_REQUEST_INIT;
add.unique_identifier.text = key;
add.new_attribute = tier;
kmip_add_attribute_response added = KMIP_ADD_ATTRIBUTE_RESPONSE_INIT;
kmip_status status = tier != NULL ? kmip_add_attribute(client, &add, &added, &error)
                                  : KMIP_STATUS_INVALID_ARGUMENT;
kmip_response_free(&added);
kmip_item_free(tier);

/* Ask for it, and read its value. */
kmip_item *reference = kmip_item_vendor_attribute_reference("example", "tier");
const kmip_item *const wanted[] = {reference};
kmip_get_attributes_request get = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
get.unique_identifier.text = key;
get.attribute_references.items = wanted;
get.attribute_references.count = 1;
kmip_get_attributes_response read = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
if (status == KMIP_STATUS_OK &&
    kmip_get_attributes(client, &get, &read, &error) == KMIP_STATUS_OK) {
    const kmip_item *value =
        kmip_attributes_get_vendor_attribute(read.attributes, "example", "tier");
    kmip_bytes text = kmip_item_get_text(value);
    printf("tier: %.*s\n", (int)text.len, text.data != NULL ? (const char *)text.data : "");

    /* Delete it. */
    kmip_delete_attribute_request forget = KMIP_DELETE_ATTRIBUTE_REQUEST_INIT;
    forget.unique_identifier.text = key;
    forget.attribute_reference = reference;
    kmip_delete_attribute_response removed = KMIP_DELETE_ATTRIBUTE_RESPONSE_INIT;
    kmip_delete_attribute(client, &forget, &removed, &error);
    kmip_response_free(&removed);
}
kmip_response_free(&read);
kmip_item_free(reference);
```

The value is an item of any type whose tag is `KMIP_TAG_ATTRIBUTE_VALUE`;
the attribute becomes its owner. The value that is read belongs to the
list, and is null if the attribute is not there. A list of attributes takes
one with `kmip_attributes_add_vendor_attribute`. The names of Eviden KMS are constants, each with
its vendor ([the list](../vendors.md#the-vendor-attributes-of-cosmian-kms)). A certificate
that is valid for a year:

```c
kmip_attributes *attributes = kmip_attributes_new();
bool given = kmip_attributes_add_vendor_attribute(
    attributes, KMIP_COSMIAN_VENDOR_IDENTIFICATION,
    KMIP_COSMIAN_ATTRIBUTE_REQUESTED_VALIDITY_DAYS,
    kmip_item_integer(KMIP_TAG_ATTRIBUTE_VALUE, 365));

kmip_certify_request certify = KMIP_CERTIFY_REQUEST_INIT;
certify.unique_identifier.text = public_key;
certify.attributes = attributes;
```

A server that was given another vendor takes that text instead of
`KMIP_COSMIAN_VENDOR_IDENTIFICATION`.

### Cosmian KMS: the subject of a certificate

Eviden KMS 5.30.0 reads the subject of *Certify* only from its own
*Certificate Attributes* structure (`KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES`),
and refuses it unless it has all 24 fields (*Certificate Subject CN* to
*Certificate Issuer DN Qualifier*, the attributes of KMIP 2.1 §4.6), the
empty ones too ([the server's discrepancies](../interop.md#cosmian-kms-5300)).
`kmip_item_cosmian_certificate_attributes` makes it from named fields: a
field left null is written empty. It goes into the list of attributes with
`kmip_attributes_add_item`, as any attribute (Rust's `.attribute(subject)`);
`kmip_attributes_add_raw` would also send it, unchecked, and is not
needed. When the server refuses the standard subject attributes ("Certify
from Subject: the subject name is not found in the attributes"), the
error's hint names this function. [`certificate.c`](../../crates/kmipkit-ffi/examples/certificate.c)
sends this structure when `KMIP_PROFILE` names Eviden KMS, and the
standard attributes otherwise.

```c
kmip_cosmian_certificate_attributes fields = KMIP_COSMIAN_CERTIFICATE_ATTRIBUTES_INIT;
fields.subject_cn = "www.example.com";
fields.subject_o = "Example";
fields.subject_c = "ES";
kmip_item *subject = kmip_item_cosmian_certificate_attributes(&fields);

kmip_attributes *attributes = kmip_attributes_new();
if (subject != NULL && kmip_attributes_add_item(attributes, subject)) {   /* the list takes it */
    kmip_certify_request request = KMIP_CERTIFY_REQUEST_INIT;
    request.unique_identifier.text = public_key;
    request.attributes = attributes;
    kmip_certify_response response = KMIP_CERTIFY_RESPONSE_INIT;
    if (kmip_certify(client, &request, &response, &error) == KMIP_STATUS_OK) {
        printf("issued %s\n", response.unique_identifier.text);
    }
    kmip_response_free(&response);
}
kmip_attributes_free(attributes);
```

The fields are those of the Rust type
[`kmipkit::vendors::cosmian::CertificateAttributes`](../rust/vendors.md#cosmian-kms-the-subject-of-a-certificate),
by the same names: `subject_cn`, `subject_o`, `subject_ou`,
`subject_email`, `subject_c`, `subject_st`, `subject_l`, `subject_uid`,
`subject_serial_number`, `subject_title`, `subject_dc`,
`subject_dn_qualifier`, and the same twelve for the issuer: `issuer_cn`,
`issuer_o`, `issuer_ou`, `issuer_email`, `issuer_c`, `issuer_st`,
`issuer_l`, `issuer_uid`, `issuer_serial_number`, `issuer_title`,
`issuer_dc`, `issuer_dn_qualifier`.

## Receiving

Nothing is interpreted until the program asks: a response arrives with a
tag `0x540001` and the library cannot know whose it is.

```c
kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
request.unique_identifier.text = id;
kmip_get_attributes_response response = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
if (kmip_get_attributes(client, &request, &response, &error) == KMIP_STATUS_OK) {
    /* An attribute with a tag of the vendor is in the list, by its tag. */
    const kmip_item *subject =
        kmip_attributes_get(response.attributes, KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES);
    kmip_bytes name = kmip_item_get_text(kmip_item_child(subject, KMIP_TAG_CERTIFICATE_SUBJECT_CN));
    if (name.data != NULL) {
        printf("%.*s\n", (int)name.len, (const char *)name.data);
    }
    /* A field of the payload with a tag of the vendor is in `extensions`. */
    for (size_t i = 0; i < response.extensions.count; i++) {
        printf("a field with tag %#x\n", (unsigned)kmip_item_tag(response.extensions.items[i]));
    }
}
kmip_response_free(&response);
```

A vendor's value of a standard enumeration arrives as its number in the
field: compare it with the `KMIP_<VENDOR>_...` constant. `kmip_value_name`
and `kmip_tag_name` answer null for it, because they name only what the
standard defines.

## Declaring the server's product

It is optional, and never changes what a request means
([the version of the product](../vendors.md#the-version-of-the-product)).

```c
/* Each element starts with its size, as KMIP_VENDOR_INIT sets it. */
static const kmip_vendor products[] = {
    {.size = sizeof(kmip_vendor), .product = "Cosmian KMS", .versioned = true,
     .major = 5, .minor = 30, .patch = 0},
};
options.vendors.items = products;
options.vendors.count = 1;
```

| Field of `kmip_vendor` | Meaning |
|---|---|
| `size` | `sizeof(kmip_vendor)`, as `KMIP_VENDOR_INIT` sets it; in a list, the same in every element (the library steps through the array by it). 0 is `KMIP_STATUS_INVALID_ARGUMENT`. |
| `product` | The product, by its full name or its first word. A name the library does not know is `KMIP_STATUS_INVALID_ARGUMENT`. |
| `versioned` | Whether the three numbers below are given. `false`: any version of the product. |
| `major`, `minor`, `patch` | The version of the product. |

`kmip_client_add_vendor` says the same of a client that is already
connected. With a version, a request that uses something of that vendor
which the version does not have fails with `KMIP_STATUS_INVALID_REQUEST`,
before anything is sent. It also gives the names the product uses in
JSON and XML: from then on every exchange reads them, and writes them with
`extension_names` by name, as with a vendor of `kmip_options` from the start
([below](#json-and-xml)).

## JSON and XML

In JSON and XML a vendor's item is written in hexadecimal unless told
otherwise, which is what the KMIP profiles say
([why, and what is read](../vendors.md#json-and-xml)).

| Field of `kmip_options` | Default | Meaning |
|---|---|---|
| `vendors` | none | The products whose own names are read, besides those of KMIP. |
| `extension_names` | `KMIP_EXTENSION_NAMES_HEXADECIMAL` | `KMIP_EXTENSION_NAMES_BY_NAME` writes the items of the declared products by their names. |
| `enumeration_names` | `KMIP_ENUMERATION_NAMES_BY_NAME` | `KMIP_ENUMERATION_NAMES_HEXADECIMAL` writes the enumeration values of KMIP itself as numbers, for a server that does not read every name. |

For an item written or read outside a connection, `kmip_item_encode_naming`
and `kmip_item_decode_naming` take the same three things in a
`kmip_naming`:

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#naming -->
```c
static const char *const products[] = {"Cosmian KMS"};
kmip_naming names = KMIP_NAMING_INIT;
names.vendors.items = products;   /* whose names are understood when reading */
names.vendors.count = 1;
names.vendor_names = true;        /* and written, instead of hexadecimal */

kmip_item *item = kmip_item_structure(KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES);
kmip_buffer json = KMIP_BUFFER_INIT;
if (kmip_item_encode_naming(item, KMIP_ENCODING_JSON, &names, &json, &error) ==
    KMIP_STATUS_OK) {
    printf("%.*s\n", (int)json.len, (const char *)json.data);
}
kmip_buffer_free(&json);

/* Without the names: what kmip_item_encode writes. */
if (kmip_item_encode(item, KMIP_ENCODING_JSON, &json, &error) == KMIP_STATUS_OK) {
    printf("%.*s\n", (int)json.len, (const char *)json.data);
}
kmip_buffer_free(&json);
kmip_item_free(item);
```

<!-- c-output: guide#naming -->
```text
{"tag":"CertificateAttributes","value":[]}
{"tag":"0x540001","value":[]}
```

The first line has the vendor's name; the second, from `kmip_item_encode`
or with `vendor_names` left `false`, has the tag in hexadecimal.
`hexadecimal_enumerations` is the third field: the values of KMIP's own
enumerations as numbers (`"value":"0x00000002"` instead of
`"value":"Active"`). The others choose the other forms the Profiles allow
for KMIP's own items (`mask_numbers`, `hexadecimal_tags`...:
[options](options.md#names-in-json-and-xml-kmip_naming)). TTLV has no
names, so none of this applies to it.

A server profile (`profile_product` and `profile_version` of
`kmip_options`) may declare its product, as `vendors` would: the profile of
Eviden KMS 5.30.0 does, and writes its items by name
([profiles.md](../profiles.md)).

## What a server accepts and KMIP does not say

The library sends what KMIP says, and checks a request against the
version of the connection before sending it
([standard first](../interop.md#standard-first-flexible-on-request)).
Three things let a program step outside that, each only where it is asked
for:

| | What it does | For |
|---|---|---|
| `kmip_call.values_as_given` | Sends enumeration values as the numbers given, without checking that the KMIP version of the connection defines them. Everything else is checked as always. | A value of KMIP 3.0 on a 2.1 connection to a server that accepts it. Never needed for a vendor's value. In a batch, from 1.5.0 on, with `kmip_batch_set_call`. |
| `kmip_attributes_add_raw` | Adds an attribute that is sent as it is: its type, and whether the version has it, are not checked. The list takes the item. | An attribute written as another version writes it; testing a server. |
| `kmip_send_raw`, `kmip_async_send_raw` | Sends a request and gives the payload of the response as the server wrote it, unread (the second through an asynchronous pool, to its completion). | Seeing what a server that does not follow KMIP answered ([diagnostics](diagnostics.md#the-payload-as-the-server-wrote-it)). |

```c
kmip_attributes *attributes = kmip_attributes_new();
kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_KEM_768);   /* KMIP 3.0 */
kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
request.object_type = KMIP_OBJECT_TYPE_PRIVATE_KEY;
request.attributes = attributes;

kmip_call call = KMIP_CALL_INIT;
call.values_as_given = true;
kmip_create_response response = KMIP_CREATE_RESPONSE_INIT;
kmip_status status =
    kmip_send_with(client, KMIP_OPERATION_CREATE, &request, &call, &response, &error);
kmip_response_free(&response);
kmip_attributes_free(attributes);
```

On a KMIP 2.1 connection, without `values_as_given`, that request is
refused before it is sent:

<!-- c-output: guide#values-refused -->
```text
INVALID_REQUEST: KMIPKit: the request cannot be sent: Cryptographic Algorithm ML-KEM-768 does not exist in KMIP 2.1
```

## Defining your own vendor

A product the library does not have is described in a file, a `vendor.yaml` in
[the format of the library's own tables](../../vendors/README.md), which `kmip_vendor_load_file`
reads for the rest of the program (`kmip_vendor_load_text`, its text). From then on the
library takes the name of the product wherever it takes one:

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#own-vendor -->
```c
const char *acme = NULL; /* "Acme KMS", for as long as the program runs */
if (kmip_vendor_load_file(vendor_file, &acme, &error) != KMIP_STATUS_OK) {
    fprintf(stderr, "%s\n", kmip_error_message(error));
    kmip_error_free(error);
    return;
}
const kmip_vendor products[] = {
    {.size = sizeof(kmip_vendor), .product = acme, .versioned = true, .major = 2, .minor = 1},
};
options.vendors.items = products;
options.vendors.count = 1;

const uint32_t rack = kmip_vendor_tag(acme, "RackPosition");
const uint32_t tokenize = kmip_vendor_value(acme, KMIP_TAG_OPERATION, "Tokenize");
printf("%06X %08X\n", rack, tokenize);
```

<!-- c-output: guide#own-vendor -->
```text
54A001 8000A001
```

The names in JSON and XML, the text for a person and the check of the product's
version are then those of any other product. The same file loaded again changes
nothing. One that is not in the format is refused with all that is wrong, each thing with its line
and what it must be, in the text of one error (`kmipkit vendor check` says the same
[before a program does](../cli/vendor.md#kmipkit-vendor-check-file)); one that says something else than the tables the library
has of that product is refused too:
`KMIP_STATUS_INVALID_ARGUMENT`. The vendor attributes of the file are checked and not kept: they need
no table ([by vendor and name](#vendor-attributes-by-vendor-and-name)). From
1.5.0 on; a file of then, without `format`, is still loaded.

Each of the things that are wrong is a value too, with its line, its column, its key and what it is:
`kmip_error_problem_at(error, index)` (a `kmip_load_problem`; `kmip_error_problem_count` says how many). And `kmip_vendor_validate(text, &error)` checks the text of a file without loading
it, as `kmipkit vendor check` does: there, a file without `format` is refused. Both from 1.6.0 on.

An enumeration of the product's own has the name of its tag, and its values are asked
for with that tag, as those of KMIP are with the tag of KMIP:
`kmip_vendor_value(acme, kmip_vendor_tag(acme, "RackColor"), "DarkRed")`. From 1.6.0 on.

To have the constants of the product in the library, for everybody:
[adding a vendor](../vendors.md#adding-a-vendor).

## Operations of a vendor

An operation KMIP does not define, whose number is `0x80000000` to
`0x8FFFFFFF`, is asked for by its number and the fields of its *Request
Payload*, with `kmip_send_operation` (or `kmip_async_send_operation`). What
comes back is the *Response Payload* as the server sent it:

```c
/* 0x80000001 stands for the number the vendor documents. */
kmip_item *payload = kmip_item_structure(KMIP_TAG_REQUEST_PAYLOAD);
kmip_item_add(payload, kmip_item_text(KMIP_TAG_COMMENT, "hello"));
kmip_item *answer = NULL;
kmip_error *error = NULL;
if (kmip_send_operation(client, 0x80000001u, payload, NULL, &answer, &error) == KMIP_STATUS_OK) {
    const kmip_item *comment = kmip_item_child(answer, KMIP_TAG_COMMENT);
    kmip_bytes text = kmip_item_get_text(comment);
    printf("%.*s\n", (int)text.len, (const char *)text.data);
}
kmip_error_free(error);
kmip_item_free(answer);
kmip_item_free(payload);
```

It is a call as any other: the version, the credentials and the header of the
connection, its errors and its trace. The library cannot know what the
operation does, so the request is sent again only if nothing of it had been
sent. In a batch it is `kmip_batch_add_operation`, whose answer
`kmip_batch_get_payload` gives. From 1.4.0 on. The three take the number of an
operation of KMIP too, for a payload of the program's own
([messages](messages.md#a-payload-you-write-yourself)).

## Message Extensions

A *Message Extension* is what a vendor lets a client say of a request beside its
payload: its *Vendor Identification*, whether it is critical, and its fields. A
server that does not know a critical one refuses the whole message, and may go
on without one that is not critical.

```c
/* 0x540001 stands for a tag the vendor documents. */
kmip_item *field = kmip_item_text(0x540001, "gold");
const kmip_item *fields[] = {field};
kmip_message_extension extension = KMIP_MESSAGE_EXTENSION_INIT;
extension.vendor_identification = "example";
extension.criticality_indicator = false;
extension.vendor_extension = (kmip_item_list){fields, 1};
kmip_item *item = NULL;
kmip_error *error = NULL;
if (kmip_message_extension_to_item(&extension, &item, &error) == KMIP_STATUS_OK) {
    const kmip_item *extensions[] = {item};
    kmip_call call = KMIP_CALL_INIT;
    call.message_extensions = (kmip_item_list){extensions, 1};
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = "an-id";
    kmip_get_response response = KMIP_GET_RESPONSE_INIT;
    if (kmip_send_with(client, KMIP_OPERATION_GET, &request, &call, &response, &error) == KMIP_STATUS_OK) {
        printf("%zu\n", response.message_extensions.count);
    }
    kmip_response_free(&response);
}
kmip_error_free(error);
kmip_item_free(item);
kmip_item_free(field);
```

The extensions of the answer that are not critical come in `message_extensions`
of the response, each an item that `kmip_message_extension_from_item` reads,
for the program to look at. The library knows none, so an answer with a
critical one is an error, as KMIP says. In a batch,
`kmip_batch_set_message_extensions` gives them to one request. `kmip_send_raw`
and `kmip_send_operation` send them and give only the payload of the answer.
From 1.5.0 on.

## Limits

They are those of the library ([limits](../vendors.md#limits)), and one
more that is the header's:

- **No typed readers.** Rust has a method per tag of a vendor; in C a
  vendor's item is read like any other item, by its tag.
