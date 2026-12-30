# Create (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The server generates a symmetric key or a *Secret Data*, stores it and
answers with its *Unique Identifier*. The key never has to leave the
server: what is used afterwards is the identifier.

The attributes say what is made (*Cryptographic Algorithm*,
*Cryptographic Length*) and what it may be used for (*Cryptographic
Usage Mask*). A key is made in the state Pre-Active, unless the request
gives an *Activation Date* that has come; it has to be Active to be used.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_create` |
| Request | `kmip_create_request` |
| Response | `kmip_create_response` |

<!-- /generated -->

## Basic example

An AES-256 key with a name, to encrypt and decrypt.
`kmip_create_request_set_aes_key` fills the type, the algorithm and the
length; the program adds the rest.

```c
kmip_attributes *attributes = kmip_attributes_new();
kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
kmip_status status = kmip_create_request_set_aes_key(&request, attributes, 256, &error);
kmip_attributes_add_name(attributes, "payments-2027", KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                          KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);

kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
if (status == KMIP_STATUS_OK &&
    kmip_create(client, &request, &created, &error) == KMIP_STATUS_OK) {
    printf("created %s\n", created.unique_identifier.text);
}
kmip_response_free(&created);
kmip_attributes_free(attributes);
```

The text of the identifier belongs to the response: copy it before
`kmip_response_free` to keep it.

`kmip_create_request_set_aes_key_for` and others like it say the usage by what
the key is for, and `kmip_attributes_add_active` makes it *Active* in the same
request: [keys made for one thing](../keys.md#keys-made-for-one-thing).

## Advanced example

A key that can be used at once and that the server never gives in clear.
Use it when the program only works with the server's *Encrypt* and
*Decrypt*. Here every attribute is written by hand.

```c
#include <time.h>

/* `made` receives the identifier of the new key. */
static kmip_status create_server_only_key(kmip_client *client, const char *name, char *made,
                                          size_t size, kmip_error **error)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                              KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
    kmip_attributes_add_name(attributes, name, KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
    /* A date that has come: the key is made Active, with no Activate. */
    kmip_attributes_add_date_time(attributes, KMIP_TAG_ACTIVATION_DATE, (int64_t)time(NULL));
    /* Get never returns it in clear... */
    kmip_attributes_add_boolean(attributes, KMIP_TAG_SENSITIVE, true);
    /* ...nor wrapped with another key. */
    kmip_attributes_add_boolean(attributes, KMIP_TAG_EXTRACTABLE, false);

    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    kmip_status status = kmip_create(client, &request, &created, error);
    if (status == KMIP_STATUS_OK &&
        (size_t)snprintf(made, size, "%s", created.unique_identifier.text) >= size) {
        fprintf(stderr, "no room for the identifier %s\n", created.unique_identifier.text);
        status = KMIP_STATUS_INVALID_ARGUMENT; /* the key exists: do not use the cut one */
    }
    kmip_response_free(&created);
    kmip_attributes_free(attributes);
    return status;
}
```

To let the key out wrapped, but never in clear, leave *Extractable* out or
set it to true.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `object_type` | `uint32_t` | **Required.** *Object Type*: what to create. Values of `ObjectType`. |
| `attributes` | `const kmip_attributes *` | *Attributes* of the new object (algorithm, length, usage, name...). |
| `protection_storage_masks` | `kmip_u32_list` | *Protection Storage Masks*: the acceptable ways of protecting the object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `object_type` | `uint32_t` | *Object Type* of the object created. Values of `ObjectType`. |
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object created. |

## What can go wrong

- **The key cannot be used**: it is still Pre-Active. Send *Activate*, or give an *Activation Date* when making it.
- **An operation with the key is refused**: its *Cryptographic Usage Mask* does not allow it. The mask is given when the key is made: KMIP does not let a client change it.
- **The server refuses the algorithm or the length.** Ask it what it supports with *Query*.
- **The name is taken**: KMIP wants each *Name* to be of one object in a server.

## Related

[Activate](activate.md), [Get](get.md), [Encrypt](encrypt.md), [Create Key Pair](create-key-pair.md), [Register](register.md).

<!-- /generated -->
