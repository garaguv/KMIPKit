# Register (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

For a key, a certificate, a secret or any other object made elsewhere:
the request has the object itself and its attributes, and the answer its
*Unique Identifier*. From then on it is an object of the server like one
made by *Create*.

The server gives the identifier. To keep the one the object had in
another server, with every attribute as it was, use *Import*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_register` |
| Request | `kmip_register_request` |
| Response | `kmip_register_response` |

<!-- /generated -->

## Basic example

Stores a 32-byte AES key that the program already has, with its name and
its usage.

```c
uint8_t material[32]; /* the key the program has, here in a file */
FILE *file = fopen("aes.key", "rb");
bool read = file != NULL && fread(material, 1, sizeof material, file) == sizeof material;
if (file != NULL) {
    fclose(file);
}

kmip_item *object = kmip_item_symmetric_key(
    kmip_item_key_block(KMIP_KEY_FORMAT_TYPE_RAW, material, sizeof material,
                        KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 256));
kmip_attributes *attributes = kmip_attributes_new();
kmip_attributes_add_name(attributes, "imported-2027", KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                          KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);

kmip_register_request request = KMIP_REGISTER_REQUEST_INIT;
bool built = read && kmip_register_request_set_object(&request, attributes, object, &error) ==
                         KMIP_STATUS_OK;
kmip_register_response registered = KMIP_REGISTER_RESPONSE_INIT;
if (built &&
    kmip_register(client, &request, &registered, &error) == KMIP_STATUS_OK) {
    printf("registered %s\n", registered.unique_identifier.text);
}
kmip_response_free(&registered);
kmip_attributes_free(attributes);
kmip_item_free(object); /* erases its copy of the key */
```

## Advanced example

Stores an X.509 certificate read from a file in DER, for example one that
another authority issued. A certificate has no key block: its bytes are the
whole object.

```c
static kmip_status register_certificate(kmip_client *client, const char *path, const char *name,
                                        kmip_error **error)
{
    uint8_t der[8192];
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return KMIP_STATUS_INVALID_ARGUMENT;
    }
    size_t len = fread(der, 1, sizeof der, file);
    bool whole = ferror(file) == 0 && feof(file) != 0; /* false: an error, or a larger file */
    fclose(file);
    if (!whole || len == 0) {
        return KMIP_STATUS_INVALID_ARGUMENT;
    }

    kmip_item *object = kmip_item_certificate(KMIP_CERTIFICATE_TYPE_X_509, der, len);
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_name(attributes, name, KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);

    /* The Object Type is taken from the object. */
    kmip_register_request request = KMIP_REGISTER_REQUEST_INIT;
    kmip_status status = kmip_register_request_set_object(&request, attributes, object, error);
    kmip_register_response registered = KMIP_REGISTER_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_register(client, &request, &registered, error);
    }
    if (status == KMIP_STATUS_OK) {
        printf("%s is %s\n", path, registered.unique_identifier.text);
    }
    kmip_response_free(&registered);
    kmip_attributes_free(attributes);
    kmip_item_free(object);
    return status;
}
```

A private key in PKCS#8 is registered in the same way, with
`kmip_item_private_key` around a `kmip_item_key_block` of the format
`KMIP_KEY_FORMAT_TYPE_PKCS_8`.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `object_type` | `uint32_t` | **Required.** *Object Type* of the object. Values of `ObjectType`. |
| `attributes` | `const kmip_attributes *` | *Attributes* to give the object. |
| `object` | `const kmip_item *` | **Required.** The object. An item whose tag is the type of the object. |
| `protection_storage_masks` | `kmip_u32_list` | *Protection Storage Masks*: the acceptable ways of protecting the object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object registered. |

## What can go wrong

- **The object and its attributes disagree**: the algorithm and the length are in the object and in the attributes, and they have to be the same.
- **The key crosses the network**, protected by TLS alone. To protect it further, register it wrapped by a key both ends have.
- **The type is refused**: not every server stores every object type, or every *Key Format Type* (Eviden KMS 5.30.0, formerly Cosmian KMS, stores no *Certificate Request*). *Query* says which types it has.

## Related

[Import](import.md), [Get](get.md), [Create](create.md), [Activate](activate.md).

<!-- /generated -->
